//! Storage backend abstraction (RFC 009, Step 1).
//!
//! Introduces the `Backend` trait so that the storage layer can be
//! progressively extended to support PostgreSQL and MariaDB without
//! changing any call site above the repo layer.
//!
//! # Dyn-safety and generic erasure
//!
//! Rust traits with generic methods are not dyn-compatible.  The public repo
//! API uses `Database::with_conn<F,R>` with generic `F` and `R`.  To keep
//! those generic call sites and still store `Arc<dyn Backend>`, `Database`
//! itself is a thin wrapper that provides the generic helpers by calling the
//! type-erased `Backend::with_conn_erased` / `with_tx_erased` methods.
//!
//! The type-erased methods take a `Box<dyn FnOnce(&Connection) -> Box<dyn Any + Send>>`
//! which avoids any generic parameter on the trait.  `Database` boxes and
//! unboxes automatically — all repos see the original `with_conn<F,R>` API.
//!
//! # Step 1 scope
//!
//! One implementation: [`SqliteBackend`].  No behaviour change; this is a
//! pure architectural refactor preparing the seam for Steps 2-3.

use crate::{
    crypto::MasterKey,
    errors::{StoreError, StoreResult},
};
use rusqlite::Connection;
use std::{
    any::Any,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

// ── Type aliases for the erased closure types ─────────────────────────────────

pub(crate) type ConnFn = Box<dyn FnOnce(&Connection) -> Box<dyn Any + Send> + Send>;
pub(crate) type TxFn = Box<
    dyn for<'tx> FnOnce(
            &rusqlite::Transaction<'tx>,
        ) -> crate::errors::StoreResult<Box<dyn Any + Send>>
        + Send,
>;
pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ── Backend trait (dyn-compatible) ────────────────────────────────────────────

/// Async storage backend — object-safe via type erasure.
///
/// Call sites never use these methods directly; they go through
/// `Database::with_conn` and `Database::with_tx` which re-introduce generics
/// on top of the erased interface.
pub trait Backend: Send + Sync {
    /// Run an erased closure on the connection asynchronously.
    /// The `Box<dyn Any + Send>` return is unwrapped by `Database::with_conn`.
    fn with_conn_erased<'a>(&'a self, f: ConnFn)
    -> BoxFuture<'a, StoreResult<Box<dyn Any + Send>>>;

    /// Run an erased closure inside a transaction asynchronously.
    fn with_tx_erased<'a>(&'a self, f: TxFn) -> BoxFuture<'a, StoreResult<Box<dyn Any + Send>>>;

    /// RFC 096-B2 S4: the same as [`Self::with_tx_erased`], except the
    /// transaction opens `BEGIN IMMEDIATE` rather than SQLite's default
    /// `DEFERRED`. C17 enable is the one caller (`Database::class_a_
    /// immediate`) -- every other command keeps calling
    /// [`Self::with_tx_erased`] unchanged. RFC 096 `:440`'s `guard_at`
    /// must be read only after the write lock is actually held, which
    /// `DEFERRED` does not guarantee (a deferred transaction's first
    /// statement decides whether it reads or writes, and SQLite does not
    /// take the lock until then).
    fn with_tx_immediate_erased<'a>(
        &'a self,
        f: TxFn,
    ) -> BoxFuture<'a, StoreResult<Box<dyn Any + Send>>>;

    /// The master encryption key.
    fn key(&self) -> &MasterKey;

    /// Short driver name (`"sqlite"`, `"postgres"`, `"mariadb"`).
    /// Stored in `sui_meta` for RFC 009 P6 startup match check.
    fn driver_name(&self) -> &'static str;

    /// Downcast helper for the sync interface (SQLite-only in Step 1).
    fn as_any(&self) -> &dyn Any;
}

// ── SqliteBackend ─────────────────────────────────────────────────────────────

/// The SQLite backend (Step 1 — the only backend).
///
/// Stores `Arc<Mutex<Connection>>` so that clones are cheap and `'static`,
/// suitable for moving into `spawn_blocking` closures.
#[derive(Clone)]
pub struct SqliteBackend {
    conn: Arc<Mutex<Connection>>,
    key: Arc<MasterKey>,
    #[cfg(test)]
    pub(crate) fault_injector: Arc<FaultInjector>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) guard_clock: Arc<GuardClock>,
}

impl SqliteBackend {
    pub fn new(conn: Connection, key: MasterKey) -> Self {
        Self {
            conn: Arc::new(Mutex::new(conn)),
            key: Arc::new(key),
            #[cfg(test)]
            fault_injector: Arc::new(FaultInjector::default()),
            #[cfg(any(test, feature = "test-support"))]
            guard_clock: Arc::new(GuardClock::default()),
        }
    }

    /// Test-only: install a commit hook that aborts (rolls back) exactly
    /// the next commit on this connection, real SQLite rejection rather
    /// than a simulated one — `commit_hook` returning `true` is SQLite's
    /// own "abort this commit" signal (rusqlite, `hooks` feature, dev-only).
    /// Self-disarms after firing once, so later commits on the same
    /// connection are unaffected.
    #[cfg(test)]
    pub(crate) fn fail_next_commit_for_test(&self) {
        #[allow(clippy::expect_used)]
        // rusqlite 0.41 made `Connection::commit_hook` take `&mut self`
        // (RUSTSEC-2026-0459's bump; release notes #1899, a use-after-free
        // fix in the hooks path) -- this guard must be mutable now.
        let mut guard = self.conn.lock().expect("database mutex poisoned");
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        #[allow(clippy::expect_used)]
        guard
            .commit_hook(Some(move || {
                !fired.swap(true, std::sync::atomic::Ordering::SeqCst)
            }))
            .expect("commit_hook");
    }

    pub fn with_conn_sync<R: 'static>(
        &self,
        f: impl FnOnce(&Connection) -> StoreResult<R>,
    ) -> StoreResult<R> {
        #[allow(clippy::expect_used)]
        let guard = self.conn.lock().expect("database mutex poisoned");
        f(&guard)
    }

    pub fn with_tx_sync<R: 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> StoreResult<R>,
    ) -> StoreResult<R> {
        #[allow(clippy::expect_used)]
        let mut guard = self.conn.lock().expect("database mutex poisoned");
        let tx = guard.transaction()?;
        let result = f(&tx)?;
        tx.commit()?;
        Ok(result)
    }
}

impl Backend for SqliteBackend {
    fn with_conn_erased<'a>(
        &'a self,
        f: ConnFn,
    ) -> BoxFuture<'a, StoreResult<Box<dyn Any + Send>>> {
        let conn = self.conn.clone();
        Box::pin(async move {
            let span = tracing::Span::current();
            tokio::task::spawn_blocking(move || {
                let _span = span.entered();
                #[allow(clippy::expect_used)]
                let guard = conn.lock().expect("database mutex poisoned");
                Ok(f(&guard))
            })
            .await
            .map_err(|e| StoreError::JoinError(e.to_string()))?
        })
    }

    fn with_tx_erased<'a>(&'a self, f: TxFn) -> BoxFuture<'a, StoreResult<Box<dyn Any + Send>>> {
        let conn = self.conn.clone();
        Box::pin(async move {
            let span = tracing::Span::current();
            tokio::task::spawn_blocking(move || {
                let _span = span.entered();
                #[allow(clippy::expect_used)]
                let mut guard = conn.lock().expect("database mutex poisoned");
                let tx = guard.transaction().map_err(StoreError::from)?;
                let result = f(&tx)?; // propagates Err → rollback (tx dropped)
                tx.commit().map_err(StoreError::from)?;
                Ok(result)
            })
            .await
            .map_err(|e| StoreError::JoinError(e.to_string()))?
        })
    }

    fn with_tx_immediate_erased<'a>(
        &'a self,
        f: TxFn,
    ) -> BoxFuture<'a, StoreResult<Box<dyn Any + Send>>> {
        let conn = self.conn.clone();
        Box::pin(async move {
            let span = tracing::Span::current();
            tokio::task::spawn_blocking(move || {
                let _span = span.entered();
                #[allow(clippy::expect_used)]
                let mut guard = conn.lock().expect("database mutex poisoned");
                let tx = guard
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(StoreError::from)?;
                let result = f(&tx)?; // propagates Err → rollback (tx dropped)
                tx.commit().map_err(StoreError::from)?;
                Ok(result)
            })
            .await
            .map_err(|e| StoreError::JoinError(e.to_string()))?
        })
    }

    fn key(&self) -> &MasterKey {
        &self.key
    }

    fn driver_name(&self) -> &'static str {
        "sqlite"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ── Fault injection (test-only) ────────────────────────────────────────────

/// Test-only failure points for RFC 094 Stage 2 item 2: "before append"
/// and "within append" (interpreted here as *after* `append_within_tx`
/// succeeds but before the transaction closure returns — `append_within_tx`
/// is a single read-then-insert with no naturally distinguishable
/// mid-point to interrupt, so both injection points bracket the call
/// rather than one landing inside it; disclosed as an interpretation, not
/// assumed). "At commit" doesn't need this type at all — see
/// [`SqliteBackend::fail_next_commit_for_test`], a real SQLite commit
/// rejection via `commit_hook`.
///
/// `#[cfg(test)]`-gated, not a Cargo feature: this compiles only into
/// `sui-id-store`'s own test binary, never into a normal build a
/// downstream crate could see or enable — the same reasoning the M2a
/// exit condition already applies to raw-access re-exports.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct FaultInjector {
    before_append: std::sync::atomic::AtomicBool,
    after_append: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl FaultInjector {
    pub(crate) fn fail_before_next_append(&self) {
        self.before_append
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn fail_after_next_append(&self) {
        self.after_append
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Consume the "before append" flag: `true` at most once per call to
    /// [`Self::fail_before_next_append`].
    pub(crate) fn take_before_append(&self) -> bool {
        self.before_append
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    /// Consume the "after append" flag: `true` at most once per call to
    /// [`Self::fail_after_next_append`].
    pub(crate) fn take_after_append(&self) -> bool {
        self.after_append
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }
}

// ── Test-only clock seam for C17's `guard_at` (RFC 096-B2 S4) ──────────────

/// RFC 096 `:440`: C17 reads `guard_at` from the store's own clock,
/// `chrono::Utc::now()`, never a caller-supplied value -- production has
/// no way to set it. `#[cfg(any(test, feature = "test-support"))]`-gated,
/// the dispatch's own exact words (`096-b2-stage4-c17-enable-and-disable-
/// 2026-11-12.md` §A row 3) -- so a test can place `guard_at` from
/// another crate's own test-support-gated fixture too, the same reach
/// [`crate::repos::federation_provider::create_enabled_for_test`] already
/// has, not narrowed to this crate's own test binary the way
/// [`FaultInjector`] is.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct GuardClock {
    override_at: std::sync::Mutex<Option<chrono::DateTime<chrono::Utc>>>,
}

#[cfg(any(test, feature = "test-support"))]
impl GuardClock {
    pub fn set(&self, at: chrono::DateTime<chrono::Utc>) {
        let Ok(mut guard) = self.override_at.lock() else {
            return;
        };
        *guard = Some(at);
    }

    /// Reads the override, if one was set, else the real clock. Never
    /// consumes the override -- unlike [`FaultInjector`]'s flags, a test
    /// placing `guard_at` wants every read inside the same test to see
    /// the same value, not just the first. A poisoned mutex (unreachable
    /// in practice: nothing panics while holding it) falls back to the
    /// real clock rather than panicking this one, the same "never abort
    /// for a defensive check" rule the rest of this crate already
    /// follows.
    pub fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.override_at
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .unwrap_or_else(chrono::Utc::now)
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
