//! # sui-id-store
//!
//! Persistence layer for sui-id. Owns the SQLite connection, runs schema
//! migrations on startup, and exposes thin repository functions for the
//! domain layer in `sui-id-core`.
//!
//! ## Encryption model
//!
//! Rather than relying on a SQLCipher-style file-level encryption (which would
//! pull in a heavy native dependency tree and complicate single-binary
//! distribution), sui-id encrypts *individual sensitive columns* at the
//! application layer using XChaCha20-Poly1305 with an authenticated tag. The
//! master key lives outside the database (env var or a separate key file with
//! strict permissions) and is never persisted next to the data it protects.

#![forbid(unsafe_code)]

pub mod backend;
pub mod backup;
pub mod crypto;
pub mod ldap_filter;
#[cfg(feature = "ldap")]
pub mod ldap_source;
pub mod user_source;

// ── Global metrics handle (RFC 006) ─────────────────────────────────────────
//
// Set once at startup by the binary crate via `set_global_metrics()`. Store
// internals (e.g. `audit::append`) can then call the metrics registry without
// any signature change at their 40+ call sites.

use std::sync::OnceLock;
static GLOBAL_METRICS: OnceLock<std::sync::Arc<metrics::Metrics>> = OnceLock::new();

/// Install the global metrics registry.  Safe to call once; subsequent calls
/// are no-ops (the `OnceLock` ignores them).  Called by the binary crate
/// immediately after constructing `AppState` when `metrics_enabled = true`.
pub fn set_global_metrics(m: std::sync::Arc<metrics::Metrics>) {
    let _ = GLOBAL_METRICS.set(m);
}

/// Borrow the global metrics registry, or `None` when metrics are disabled.
#[inline]
pub fn global_metrics() -> Option<&'static metrics::Metrics> {
    GLOBAL_METRICS.get().map(|m| m.as_ref())
}

pub mod commands;
pub mod db;
pub mod dev_mode_marker;
pub mod errors;
pub mod federation_policy;
pub mod master_key_check;
pub mod master_key_rotation;
pub mod metrics;
pub mod migrations;
pub mod models;
pub mod read_conn;
pub mod registry;
pub mod repos;
pub mod sealed_columns;
pub mod sql;

pub use db::Database;
pub use errors::{StoreError, StoreResult};
pub use read_conn::{ReadConn, ReadStatement};

#[cfg(test)]
mod tests_rfc021;

#[cfg(test)]
mod tests_rfc095_stage4a;
#[cfg(test)]
mod tests_rfc096_b1_stage1;
#[cfg(test)]
mod tests_rfc096_b1_stage11b;
#[cfg(test)]
mod tests_rfc096_b1_stage8;
#[cfg(test)]
mod tests_rfc096_b2_stage1;
#[cfg(test)]
mod tests_rfc096_b2_stage2a;
#[cfg(test)]
mod tests_rfc103;
#[cfg(test)]
mod tests_rfc105;
#[cfg(test)]
mod tests_rfc112;
#[cfg(test)]
mod tests_rfc115;
#[cfg(test)]
mod tests_rfc142;
#[cfg(test)]
mod tests_rfc142_stage4;
#[cfg(test)]
mod tests_rfc151;
#[cfg(test)]
mod tests_rfc152_q6a;
#[cfg(test)]
mod tests_rfc152_q6b;
#[cfg(test)]
mod tests_rfc152_q7;

#[cfg(test)]
mod tests_state_machine;
