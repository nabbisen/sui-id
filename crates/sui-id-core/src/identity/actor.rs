//! Actor capability types (RFC 081).
//!
//! sui-id's real isolation boundaries are role scope (Admin / Auditor / User),
//! self vs other, and client binding. This module makes those boundaries
//! explicit in the type system: an [`Actor`] context constructed only by the
//! authentication layer, and marker-carrying capability types —
//! [`AdminActor`], [`ReadOnlyAdminActor`], [`SelfActor`] — that privileged
//! domain mutations require. A privileged call without proof of privilege
//! is a compile error; an auditor reaching a mutation signature cannot compile.
//!
//! **Security properties:**
//! - **P1 (deny by construction):** No admin domain mutation is callable
//!   without an [`AdminActor`]; no [`AdminActor`] exists without passing
//!   the role check in [`Actor::into_admin`]. RFC 155 D2 (`0.100.0`):
//!   that check now also refuses a console account (`Admin`/`Auditor`)
//!   with no second factor -- the door, beside `class_a_body`'s own
//!   in-transaction form of the same rule.
//! - **P2 (read/write separation):** [`ReadOnlyAdminActor`] reaches no
//!   mutation signature; an Auditor session cannot mutate even if a handler
//!   is mis-wired.
//! - **P3 (self-scope):** Self-service mutations target only
//!   `actor.user_id()`; cross-user targeting via `/me/*` is not expressible.
//! - **P4 (no forgery):** [`Actor`] has no public constructor, no
//!   `Deserialize`, no `Clone`. It is constructed only by the
//!   `from_session` factory called from the Axum extractors.
//! - **P5 (per-request):** Actors are per-request values, never cached
//!   across requests. Role change or session revocation takes effect
//!   immediately on the next request.

use sui_id_shared::ids::{SessionId, UserId};
use sui_id_store::models::Role;

use crate::authz::{self, Action, Decision};

// ── Core actor type ───────────────────────────────────────────────────────────

/// Proof of an authenticated principal. Constructible only by the
/// session-resolution path (the `from_session` factory below, called from
/// the Axum extractors). Has no public constructor, no `Deserialize`, and
/// no `Clone` — it cannot be forged or cached (RFC 081 P4, P5).
#[derive(Debug)]
pub struct Actor {
    user_id: UserId,
    role: Role,
    session_id: SessionId,
    holds_second_factor: bool,
}

impl Actor {
    /// Construct an [`Actor`] from a verified session.
    ///
    /// This is the **only** constructor. It is `pub(crate)` — only the
    /// binary-crate extractors (which live in `sui-id`, which depends on
    /// `sui-id-core`) should call this. Domain functions receive the
    /// capability type, not this factory.
    ///
    /// The caller is responsible for ensuring `user_id`, `role`, and
    /// `session_id` come from a verified, non-expired session row.
    /// `holds_second_factor` (RFC 155 D7) is irrelevant to a non-console
    /// role; pass the real value from [`sui_id_store::repos::users::holds_second_factor`]
    /// when the caller has one, `false` otherwise ([`Self::into_admin`]
    /// and [`Self::into_read_admin`] fail on role alone for `User`, so
    /// the value never changes that outcome).
    pub fn from_session(
        user_id: UserId,
        role: Role,
        session_id: SessionId,
        holds_second_factor: bool,
    ) -> Self {
        Self {
            user_id,
            role,
            session_id,
            holds_second_factor,
        }
    }

    /// The authenticated user's id.
    pub fn user_id(&self) -> UserId {
        self.user_id
    }

    /// The authenticated user's role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The session that backs this actor's authority.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Whether the authenticated account holds a second factor (RFC 155
    /// D7). Meaningful only for a console role; see [`Self::from_session`].
    pub fn holds_second_factor(&self) -> bool {
        self.holds_second_factor
    }

    /// Attempt to produce an [`AdminActor`] (write-capable).
    ///
    /// Succeeds only if the actor's role is `Admin` **and** (RFC 155 D2)
    /// the account holds a second factor. Delegates the role decision to
    /// the RFC 082 authorization core to keep that rule in one place.
    ///
    /// On failure, returns `Err(self)` so the caller can convert to a
    /// different capability or return a 403 -- or, on the factor refusal
    /// specifically, redirect to the account's two-factor setup (D2's
    /// door).
    pub fn into_admin(self) -> Result<AdminActor, Actor> {
        if authz::authorize(self.role, Action::AdminWriteUsers) == Decision::Permit
            && self.holds_second_factor
        {
            Ok(AdminActor(self))
        } else {
            Err(self)
        }
    }

    /// Attempt to produce a [`ReadOnlyAdminActor`] (read-only admin or auditor).
    ///
    /// Succeeds for `Admin` and `Auditor` roles, and (RFC 155 D2) only
    /// when the account holds a second factor; fails for `User` and for
    /// a console role with none.
    pub fn into_read_admin(self) -> Result<ReadOnlyAdminActor, Actor> {
        if authz::authorize(self.role, Action::AdminReadUsers) == Decision::Permit
            && self.holds_second_factor
        {
            Ok(ReadOnlyAdminActor(self))
        } else {
            Err(self)
        }
    }

    /// Produce a [`SelfActor`] — always succeeds for any authenticated actor.
    ///
    /// Self-service operations are permitted for all roles (RFC 082 P5).
    pub fn into_self(self) -> SelfActor {
        SelfActor(self)
    }

    /// Check whether a specific action is permitted for this actor.
    ///
    /// Delegates entirely to the RFC 082 authorization core. Callers that
    /// need finer-grained checks (e.g. the last-admin guard) should call
    /// this with the appropriate [`Action`] variant.
    pub fn authorize(&self, action: Action) -> Decision {
        authz::authorize(self.role, action)
    }
}

// ── Capability types ──────────────────────────────────────────────────────────

/// Proof that the actor has `Admin` role and may perform mutations.
///
/// Only constructible via [`Actor::into_admin`]. Reaching a function that
/// takes `&AdminActor` without having called `into_admin` is a compile error.
pub struct AdminActor(Actor);

impl AdminActor {
    /// The underlying actor (exposes `user_id`, `session_id`, `role`).
    pub fn actor(&self) -> &Actor {
        &self.0
    }

    /// Convenience: the actor's user id (for audit attribution).
    pub fn user_id(&self) -> UserId {
        self.0.user_id
    }

    /// Convenience: the actor's session id.
    pub fn session_id(&self) -> SessionId {
        self.0.session_id
    }

    /// Downgrade to a [`ReadOnlyAdminActor`] for read-path calls.
    ///
    /// There is no upgrade path; once downgraded, the capability is read-only.
    pub fn as_read_only(&self) -> ReadOnlyAdminActor {
        // Safe to construct directly: AdminActor already passed the Admin
        // and (RFC 155 D2) factor checks, and Admin ⊇ Auditor in the read
        // permission set.
        ReadOnlyAdminActor(Actor {
            user_id: self.0.user_id,
            role: self.0.role,
            session_id: self.0.session_id,
            holds_second_factor: self.0.holds_second_factor,
        })
    }

    /// Check a specific action (e.g. the last-admin guard with the
    /// environmental boolean already resolved by the caller).
    pub fn authorize(&self, action: Action) -> Decision {
        authz::authorize(self.0.role, action)
    }
}

/// Proof that the actor may read admin surfaces (Admin or Auditor role).
///
/// Only constructible via [`Actor::into_read_admin`] or
/// [`AdminActor::as_read_only`]. No mutation function takes this type.
pub struct ReadOnlyAdminActor(Actor);

impl ReadOnlyAdminActor {
    /// The underlying actor.
    pub fn actor(&self) -> &Actor {
        &self.0
    }

    /// Convenience: the actor's user id.
    pub fn user_id(&self) -> UserId {
        self.0.user_id
    }

    /// The actor's role (Admin or Auditor — callers use this for `can_write`
    /// rendering decisions without needing the write-capable [`AdminActor`]).
    pub fn role(&self) -> Role {
        self.0.role
    }

    /// `true` when the underlying role is `Admin` (write-capable).
    ///
    /// Replaces the free-floating `can_write: bool` rendering flag.
    pub fn can_write(&self) -> bool {
        self.0.role == Role::Admin
    }
}

/// Proof of any authenticated actor, scoped to self-service operations.
///
/// Self-service mutations must call `actor.user_id()` to determine their
/// target — a caller-supplied target id is not accepted by the self-service
/// domain functions, making cross-user targeting via `/me/*` structurally
/// impossible (RFC 081 P3).
pub struct SelfActor(Actor);

impl SelfActor {
    /// The authenticated user's id — this is the *only* valid target for
    /// self-service operations.
    pub fn user_id(&self) -> UserId {
        self.0.user_id
    }

    /// The actor's session id (used for self-revocation of the current
    /// session).
    pub fn session_id(&self) -> SessionId {
        self.0.session_id
    }

    /// The actor's role (for rendering or further authorization checks).
    pub fn role(&self) -> Role {
        self.0.role
    }
}

#[cfg(test)]
#[path = "actor/tests.rs"]
mod tests;
