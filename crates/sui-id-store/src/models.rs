//! Internal domain row types.
//!
//! These mirror the DB schema closely. They are the input/output type for
//! the repository functions in [`crate::repos`]. The distinction from the
//! public API DTOs in `sui-id-shared::api` is deliberate: storage and wire
//! formats evolve independently.

use chrono::{DateTime, Utc};
use sui_id_shared::ids::{ClientId, EmailOutboxId, SessionId, SigningKeyId, UserId};
use sui_id_shared::{CodeHash, FamilyId, RefreshTokenId};

/// Administrative access level for a user account (RFC 071, migration 0027).
///
/// The three values correspond to the `role` column's check constraint.
/// `is_admin` (the old boolean column) is still written in parallel until
/// migration 0029 drops it; read paths use `role` exclusively after v0.59.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Full administrative capability — can read and mutate all admin state.
    Admin,
    /// Read-only access to all admin surfaces; cannot mutate any state.
    Auditor,
    /// End-user self-service only (`/me/*` routes).
    User,
}

impl Role {
    /// Parse from the database string value.
    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Self::Admin),
            "auditor" => Some(Self::Auditor),
            "user" => Some(Self::User),
            _ => None,
        }
    }
    /// Database / API string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Auditor => "auditor",
            Self::User => "user",
        }
    }
    /// True if the role permits administrative READ access (admin or auditor).
    pub fn can_read_admin(self) -> bool {
        matches!(self, Self::Admin | Self::Auditor)
    }
    /// True if the role permits administrative WRITE access (admin only).
    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
/// Source of a user's identity (RFC 005).
pub enum UserSource {
    /// Credentials stored locally in the `credentials` table.
    #[default]
    Local,
    /// Authenticated via a read-only LDAP bind; no local password stored.
    Ldap,
}

impl UserSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Ldap => "ldap",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "local" => Some(Self::Local),
            "ldap" => Some(Self::Ldap),
            _ => None,
        }
    }
    pub fn is_local(&self) -> bool {
        matches!(self, Self::Local)
    }
}

#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: UserId,
    pub username: String,
    pub display_name: Option<String>,
    /// Original-case email address. Added in migration 0012.
    /// NULL = "we don't have one"; userinfo omits the `email` claim in
    /// that case. The original case is preserved so the UI can display
    /// what the user typed at registration.
    pub email: Option<String>,
    /// Case-folded form of `email` (lower + trim). Added in migration
    /// 0020. Used for all uniqueness checks and lookup-by-email paths
    /// (including forgot-password) so that "Alice@Example.com" and
    /// "alice@example.com" resolve to the same account.
    pub email_normalized: Option<String>,
    /// Timestamp at which an address was confirmed by consuming a
    /// verification link (RFC 101 D1). Never set by an admin, never set
    /// at creation, never inferred — see [`UserRow::email_is_verified`].
    pub email_verified_at: Option<DateTime<Utc>>,
    /// The normalized address that was verified. Added in migration 0060
    /// (RFC 101 R3); `NULL` exactly when `email_verified_at` is `NULL`
    /// (migration 0060's CHECK). Distinct from `email_normalized`, which
    /// is whatever address is currently on the account and may have
    /// changed since verification — see [`UserRow::email_is_verified`].
    pub email_verified_address: Option<String>,
    /// Preferred UI locale, BCP-47 tag (e.g. "ja", "en"). NULL =
    /// no preference; the application falls back through Cookie /
    /// Accept-Language / server default. Added in migration 0016.
    pub preferred_lang: Option<String>,
    /// Legacy boolean admin flag — kept in sync with `role` until migration
    /// 0029 drops this column. New code must read `role` instead.
    pub is_admin: bool,
    /// RFC 071 role (migration 0027). Authoritative source of admin access.
    pub role: Role,
    pub is_disabled: bool,
    pub is_deleted: bool,
    /// RFC 074: timestamp of the user's most recent successful login
    /// (migration 0030). NULL until first login after this column was added.
    pub last_login_at: Option<DateTime<Utc>>,
    /// Stable per-user UUID handle for WebAuthn `user.id`. Backfilled
    /// at migration 0004 time for users created before that. Decoupled
    /// from `id` (sui-id `UserId`) on purpose so the relying-party
    /// handle can be rotated independently without breaking foreign
    /// keys.
    pub user_uuid: uuid::Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Consecutive failed password attempts since last success.
    /// Reset to 0 on a successful password verification.
    pub failed_login_count: i64,
    /// Earliest moment the account becomes eligible for password
    /// verification again. None means "not locked". A `Some(t)` with
    /// `t` already in the past represents a stale lock that has
    /// expired and will be cleared on the next sign-in.
    pub locked_until: Option<DateTime<Utc>>,
    /// RFC 005: source of this user's identity.
    /// `'local'` — password stored in `credentials` table.
    /// `'ldap'`  — authenticated via LDAP bind; no `credentials` row.
    pub source: UserSource,
    /// RFC 005: opaque stable identifier from the external source
    /// (objectGUID, entryUUID, DN).  `None` for `source='local'` users.
    pub external_stable_id: Option<String>,
}

impl UserRow {
    /// The one rule for "is this user's email verified" (RFC 101 D1/D2,
    /// R3's dispatch §3.2). True only when a verification link was
    /// consumed for the address *currently* on the account — not merely
    /// that one was consumed at some point in the past for whatever
    /// address was live then.
    ///
    /// Every claim site (OIDC `email_verified`, forgot-password's
    /// unverified-local filter, the account overview) must call this and
    /// nothing else: reading `email_verified_at` directly elsewhere would
    /// let an address change silently keep the old verification, which is
    /// exactly the hole D1's amendment closes.
    pub fn email_is_verified(&self) -> bool {
        self.email_verified_at.is_some() && self.email_verified_address == self.email_normalized
    }
}

// ── Federation (RFC 004) ────────────────────────────────────────────────────

/// Upstream provisioning policy for a federation provider.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ProvisionMode {
    /// User must authenticate locally to create the link.
    #[default]
    LinkOnly,
    /// Create a password-less local user on first sign-in (gated on
    /// `email_verified = true`; otherwise held for admin approval).
    ProvisionOnFirstLogin,
}

impl ProvisionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LinkOnly => "link_only",
            Self::ProvisionOnFirstLogin => "provision_on_first_login",
        }
    }

    /// RFC 096 `:363`: *"Exactly `link_only` or `provision_on_first_login`"*.
    /// RFC 096-B2 S2a: the former `parse` mapped every unrecognised value to
    /// `LinkOnly`, which made a malformed stored row or a config typo
    /// indistinguishable from an operator's real choice. Every caller is
    /// measured in the S2a review package; a stored value this cannot read
    /// is a malformed row, not `link_only`.
    pub fn try_parse(s: &str) -> Result<Self, InvalidProvisionMode> {
        match s {
            "link_only" => Ok(Self::LinkOnly),
            "provision_on_first_login" => Ok(Self::ProvisionOnFirstLogin),
            other => Err(InvalidProvisionMode(other.to_string())),
        }
    }
}

/// The exact text `ProvisionMode::try_parse` was given, when it is neither
/// permitted value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidProvisionMode(pub String);

impl std::fmt::Display for InvalidProvisionMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} is not \"link_only\" or \"provision_on_first_login\"",
            self.0
        )
    }
}

impl std::error::Error for InvalidProvisionMode {}

/// RFC 096-B2 S1 (migration 0050): whether a provider has been through a
/// successful C17 preflight/enable since its trust policy last changed.
/// `Validated` is written only by a successful C17 enable (S4); every new
/// or migrated row starts `RequiresReview`, and this stage never writes
/// `Validated` itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ValidationStatus {
    #[default]
    RequiresReview,
    Validated,
}

impl ValidationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RequiresReview => "requires_review",
            Self::Validated => "validated",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "validated" => Self::Validated,
            _ => Self::RequiresReview,
        }
    }
}

/// Upstream OIDC identity-provider configuration (RFC 004).
#[derive(Debug, Clone)]
pub struct FederationProviderRow {
    pub id: sui_id_shared::ids::FederationProviderId,
    pub slug: String,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    /// XChaCha20-Poly1305 ciphertext of the client secret.
    /// `None` for public clients (no secret).
    pub client_secret_enc: Option<Vec<u8>>,
    /// Space-separated requested scopes (e.g. `"openid email"`).
    pub scopes: String,
    pub provision_mode: ProvisionMode,
    pub enabled: bool,
    /// RFC 134 D3: space-separated HTTPS origins the provider's discovery
    /// document may name. Empty means the issuer's origin alone.
    pub allowed_origins: String,
    /// RFC 094 `:528`'s trust-policy version. Canonical, checked `u64`
    /// represented as `0..=i64::MAX` (migration 0050's own comment
    /// explains why that range, not the full `u64` range). New and
    /// migrated rows start at `0`. Written only by C16 (create) and C23
    /// (S2+); this field is read-only from every other call site.
    pub config_version: i64,
    /// RFC 094 `:528`'s activation-generation counter — enable/disable
    /// authority, never substituted for `config_version`. Same
    /// representation and starting value as it. Written only by
    /// C17/C18/C23 (S2+).
    pub activation_generation: i64,
    /// RFC 096-B2 S1 (migration 0050): `requires_review` until a
    /// successful C17 enable (S4) moves it to `validated`.
    pub validation_status: ValidationStatus,
    /// The following six `evidence_*` fields are RFC 094 `:506-512`'s
    /// preflight-evidence binding (`version`/`activation generation`/
    /// `policy digest`/`observed_at`/bounded metadata and key-set
    /// fingerprints), always `NULL` until a successful C17 enable writes
    /// them (S4), and cleared by disable/C23/C18. No code outside C17
    /// enable may write any of the six, and none may ever be read as
    /// re-enable authority (architecture.md `:248-250`).
    pub evidence_config_version: Option<i64>,
    pub evidence_activation_generation: Option<i64>,
    /// SHA-256 over the complete durable trust policy (RFC 096
    /// `:419-432`), raw 32 bytes.
    pub evidence_policy_digest: Option<Vec<u8>>,
    /// The trusted `observed_at` C17's `0 <= guard_at - observed_at <
    /// 600s` guard is checked against.
    pub evidence_observed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Bounded fingerprint of the validated discovery metadata document,
    /// raw 32 bytes (migration 0050's own comment: a storage-format
    /// choice, not yet a construction S3 has settled).
    pub evidence_metadata_fingerprint: Option<Vec<u8>>,
    /// Bounded fingerprint of the validated JWKS key set, same
    /// representation as `evidence_metadata_fingerprint`.
    pub evidence_jwks_fingerprint: Option<Vec<u8>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    /// RFC 096-B2 S2a (migration 0051): the ID-token signature algorithms
    /// this provider is trusted to use, canonically encoded (tokens from
    /// the closed set, in the set's fixed order, single-space separated).
    /// `NULL` means "not recorded" — every pre-0051 row, and `requires_
    /// review` means a provider's trust policy, including this field, has
    /// not been reconfirmed since.
    pub id_token_algs: Option<String>,
}

/// A confirmed link between a local user and an upstream identity (RFC 004).
#[derive(Debug, Clone)]
pub struct FederationLinkRow {
    pub user_id: sui_id_shared::ids::UserId,
    pub provider_id: sui_id_shared::ids::FederationProviderId,
    /// The `sub` claim from the upstream ID token — the mapping key (P1).
    pub upstream_sub: String,
    /// Last-seen upstream email; metadata only — never used for mapping (P1).
    pub upstream_email: Option<String>,
    pub linked_at: chrono::DateTime<chrono::Utc>,
    pub last_seen_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone)]
pub struct CredentialRow {
    pub user_id: UserId,
    pub password_hash: String,
    pub updated_at: DateTime<Utc>,
}

/// Per-client consent screen policy (RFC 038).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ConsentPolicy {
    /// No consent screen — first-party default. Existing behaviour.
    ///
    /// RFC 136 D1: correct when the client actually is first-party (an
    /// administrator created it and already decided to trust it), but
    /// wrong as this enum's own derived default for anyone else — a
    /// self-registered client is, by construction, not first-party, and
    /// `#[default]` here exists for `Default::default()` call sites that
    /// genuinely mean the administrator case, not as a fallback a
    /// dynamic-registration code path should ever reach silently. See
    /// `FirstTime` below and `dynamic_register.rs`'s explicit set of it —
    /// this is the comment that should stop a future reader from
    /// "simplifying" that explicit set into relying on this default
    /// because the two enum values happen to sit next to each other.
    #[default]
    None,
    /// Show consent on first authorization; skip if prior grant covers
    /// the requested scopes.
    ///
    /// RFC 136 D1: the right default for a self-registered client. A
    /// client that registered itself through a protocol endpoint
    /// (`dynamic_register.rs`) is not first-party by construction — the
    /// administrator never looked at it — so showing consent once, before
    /// any token is issued to it, is the floor for a user to see and
    /// approve what it can do.
    FirstTime,
    /// Always show the consent screen regardless of stored grants.
    ///
    /// RFC 136 D1: rejected as a default for anything, at acceptance.
    /// Asking the user again after they have already decided trains
    /// people to click through the screen that exists to make them stop
    /// and read — the opposite of what a consent screen is for.
    Always,
}

impl ConsentPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::FirstTime => "first_time",
            Self::Always => "always",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "first_time" => Self::FirstTime,
            "always" => Self::Always,
            _ => Self::None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
/// How a client was registered (RFC 008).
pub enum RegistrationSource {
    /// Registered by an operator via the admin panel (default).
    #[default]
    Admin,
    /// Self-registered via RFC 7591 dynamic client registration.
    Dynamic,
}

impl RegistrationSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Dynamic => "dynamic",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "dynamic" => Self::Dynamic,
            _ => Self::Admin,
        }
    }
}

/// RFC 7591 §2's closed set of three, exactly as
/// `dynamic_registration_validation::validate_auth_method` already
/// validates it (RFC 095 M3 stage 2). Typed rather than a bare `String`
/// because the set is closed and small — the same reasoning
/// `RegistrationSource`/`ConsentPolicy` already apply on this struct.
///
/// No `Default` impl: unlike `RegistrationSource`, there is no row for
/// which defaulting this is correct. A client whose method was never
/// recorded is `ClientRow::token_endpoint_auth_method == None` (the
/// `Option`, not this type) — RFC 095 M3 stage 4a's own C1 decision, kept
/// distinct from `Self::None` (the RFC 7591 wire value `"none"`, a
/// *recorded* choice of no client authentication).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenEndpointAuthMethod {
    /// RFC 7591 wire value `"none"` — a public client, no secret.
    None,
    ClientSecretBasic,
    ClientSecretPost,
    /// RFC 095 M3 stage 4b §0.2: a stored value outside the closed set
    /// above. Unreachable through the application — `validate_auth_method`
    /// is the only writer, and the model is this enum — so the only way a
    /// row gets here is a database changed from outside: a hand-edit, a
    /// restore from a different build, or a future version writing a
    /// value this one does not know.
    ///
    /// This variant exists specifically so that case is distinguishable
    /// from `ClientRow::token_endpoint_auth_method == None` (genuinely
    /// unrecorded). Before this variant existed, `parse` returned `None`
    /// for both — a stored-but-unparseable value and a `NULL` column
    /// collapsed into the same case, which silently exempted the former
    /// from stage 4b's channel check instead of failing it closed. See
    /// `authorize::authenticate_client`.
    Unknown(String),
}

impl TokenEndpointAuthMethod {
    /// Allocates for every call now that `Unknown` must return its own
    /// stored value rather than a `&'static str` — not a hot path (write
    /// time and admin-view render time only), so the simplicity of one
    /// return type for all four variants is worth the allocation.
    pub fn as_str(&self) -> String {
        match self {
            Self::None => "none".to_string(),
            Self::ClientSecretBasic => "client_secret_basic".to_string(),
            Self::ClientSecretPost => "client_secret_post".to_string(),
            Self::Unknown(raw) => raw.clone(),
        }
    }
    /// Infallible, unlike before this stage: every string is now
    /// representable, either as one of the three known variants or as
    /// `Unknown`. The caller's own `Option` (on the column read, via
    /// `Option::map` rather than `Option::and_then`) is what still
    /// expresses "no value was stored at all" — this function is never
    /// asked to represent that case and must not be given the chance to
    /// confuse it with one of these four.
    pub fn parse(s: &str) -> Self {
        match s {
            "none" => Self::None,
            "client_secret_basic" => Self::ClientSecretBasic,
            "client_secret_post" => Self::ClientSecretPost,
            other => Self::Unknown(other.to_owned()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientRow {
    pub id: ClientId,
    pub name: String,
    pub confidential: bool,
    pub secret_hash: Option<String>,
    pub redirect_uris: Vec<String>,
    /// Space-separated list of permitted scope values. RFC 152 D9 (Q6a):
    /// an empty string permits nothing — migration `0056`'s `CHECK`
    /// refuses writing one, and every row from before it was backfilled
    /// with an explicit list.
    pub allowed_scopes: String,
    /// Logout return URIs registered for this client. Independent of
    /// `redirect_uris`. An empty list triggers a fall-back to
    /// `redirect_uris` for backwards compatibility (with a deprecation
    /// log line) — see `sui_id_core::session::resolve_post_logout_uri`.
    pub post_logout_redirect_uris: Vec<String>,
    pub is_disabled: bool,
    pub is_deleted: bool,
    /// Per-client consent policy (RFC 038).
    pub consent_policy: ConsentPolicy,
    /// RFC 008: how the client was registered.
    pub registered_via: RegistrationSource,
    /// RFC 008: application logo URL (validated HTTPS). For a dynamically
    /// registered client, never fetched *by construction* — RFC 095 M3
    /// stage 5's `registered_via` gate in
    /// `sui_id_web::pages::oidc::render_consent` drops it before it reaches
    /// the page. For an admin-registered client it is emitted as `<img
    /// src>` on the consent screen; it is not fetched today only because
    /// `sui_id::http::security_headers` sets `img-src 'self' data:`, a
    /// header in another crate, not a property of this field.
    pub logo_uri: Option<String>,
    /// RFC 008: application home-page URL (validated HTTPS). Rendered as a
    /// user-activated link on the consent screen, never an automatic
    /// request.
    pub homepage_uri: Option<String>,
    /// RFC 008: application identity URLs (validated HTTPS). Not rendered
    /// anywhere today — stored and echoed only.
    pub privacy_policy_uri: Option<String>,
    pub tos_uri: Option<String>,
    /// RFC 095 M3 stage 4a. `None` means *unrecorded* — a client row that
    /// predates migration `0049` and was never asked (RFC 095 M3 stage
    /// 4a's own C1 decision) — not a default. Stage 4b's channel check
    /// exempts exactly this class; `sui_id_web`'s client views must mark
    /// it as unrecorded, never render it as `client_secret_basic`.
    pub token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
    /// RFC 095 M3 stage 4a. Same `None`-means-unrecorded rule as
    /// `token_endpoint_auth_method`. JSON-array storage, matching
    /// `redirect_uris`/`post_logout_redirect_uris` on this table.
    pub grant_types: Option<Vec<String>>,
    /// RFC 095 M3 stage 4a. Same `None`-means-unrecorded rule as
    /// `token_endpoint_auth_method`. JSON-array storage.
    pub response_types: Option<Vec<String>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A stored user consent record (RFC 038).
#[derive(Debug, Clone)]
pub struct UserConsentRow {
    pub user_id: UserId,
    pub client_id: ClientId,
    /// Space-separated granted scope tokens.
    pub granted_scopes: String,
    pub granted_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AuthorizationCodeRow {
    /// SHA-256 hex digest of the code plaintext. The plaintext is never
    /// stored; a DB leak cannot expose outstanding codes for replay.
    pub code_hash: CodeHash,
    pub client_id: ClientId,
    pub user_id: UserId,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub expires_at: DateTime<Utc>,
    pub consumed: bool,
    pub created_at: DateTime<Utc>,
    /// Snapshot of the originating session's authentication factors,
    /// taken at code issuance. Read at the token endpoint to populate
    /// the resulting ID token's `acr` / `amr`. We snapshot rather
    /// than dereferencing back to the session because the session
    /// can be revoked between authorize and token without affecting
    /// the validity of an already-issued auth code.
    pub auth_methods: Vec<sui_id_shared::AuthMethod>,
    /// The originating session's `authenticated_at` at the moment this
    /// code was issued (RFC 152 D2, Q6a). Carried into the access-token
    /// exchange's `auth_time`, and from there into the refresh token and
    /// every ID token. Not an `Option`: migration `0056` deletes every
    /// `auth_codes` row before adding this column, so no row this type
    /// describes is ever read without one.
    pub auth_time: DateTime<Utc>,
}

/// How long a session lasts, whichever way the person signed in. The one
/// definition: every place that opens a session reads it, and so does the
/// text that states it.
pub const SESSION_LIFETIME_HOURS: i64 = 12;

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: SessionId,
    pub user_id: UserId,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// Which authentication factors were used to establish this
    /// session. Read at ID-token issuance to populate `acr` / `amr`.
    /// Stored as a JSON array of [`sui_id_shared::AuthMethod`] values
    /// in the database. An empty list represents a pre-migration
    /// session and is treated as single-factor by issuance code.
    pub auth_methods: Vec<sui_id_shared::AuthMethod>,
    /// Most recent moment at which this session re-proved a strong
    /// factor — set on initial login when MFA was used, and updated
    /// every time the user completes a step-up challenge. Used by
    /// `core::step_up::is_fresh` to decide whether a sensitive
    /// action can proceed without a fresh challenge. `None` means
    /// either the session was established with password-only
    /// authentication, or the row predates the v0.20.0 migration —
    /// either way the freshness check refuses.
    pub last_step_up_at: Option<DateTime<Utc>>,
    /// Which factor made `last_step_up_at` fresh: `"totp"`, `"webauthn"`,
    /// `"password"`, or `None` for a pre-RFC-102-stage-3 row or a session
    /// that has never stepped up. RFC 154 §3.1's rule reads this alongside
    /// `last_step_up_at`, not `last_step_up_at` alone — a stale or
    /// unparseable value satisfies nothing, whatever its age.
    pub last_step_up_method: Option<String>,
    /// Most recent moment at which this session was presented in
    /// an authenticated request. Backs the v0.25.0 idle-session
    /// timeout — when `now - last_used_at >
    /// idle_session_timeout_secs` (and the timeout is non-zero),
    /// `session::resolve` revokes the row before returning. The
    /// column is `NULL` for rows from before migration 0018 and
    /// for sessions that have never been re-presented; the
    /// application treats `NULL` as "as old as `created_at`",
    /// which is the conservative choice.
    pub last_used_at: Option<DateTime<Utc>>,
    /// The moment this session's user last presented a credential to
    /// sui-id itself, or (for a federated sign-in, until Q6b proves it
    /// upstream) the moment sui-id accepted the provider's answer (RFC
    /// 152 D2, Q6a). Set to `created_at` by every insert, moved to
    /// `now` by a completed step-up (L05), never moved by B7's password
    /// re-check. Carried, unchanged, into every authorization code's and
    /// refresh token's own `auth_time`, and from there into every ID
    /// token's `auth_time` claim.
    ///
    /// Not an `Option`: migration `0056` backfills every pre-existing row
    /// to its own `created_at` (older than the truth, never newer — D2's
    /// rule), so this is always present. A row read with it missing is
    /// `StoreError::Integrity`, not a silent default.
    pub authenticated_at: DateTime<Utc>,
    /// Where `authenticated_at` came from (RFC 152 D2, Q6b): whether it
    /// can meet a fresh-sign-in requirement at all. See
    /// [`SignInTimeSource::meets_a_fresh_requirement`].
    ///
    /// Not an `Option`, for the same reason as `authenticated_at`:
    /// migration `0057` backfills every pre-existing row, and a row read
    /// with it missing is `StoreError::Integrity`. No `DEFAULT` in SQL
    /// either — an insert that forgets the column would otherwise claim
    /// a checked credential by default, which fails open.
    pub authenticated_by: SignInTimeSource,
}

/// Where a session's `authenticated_at` came from (RFC 152 D2, Q6b).
/// `auth_time` may be older than the truth; it may never be newer — so
/// only a source this type trusts to have actually checked something at
/// that moment may satisfy a fresh-sign-in requirement (`prompt=login`,
/// an exceeded `max_age`, on the re-authentication marker's own path).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInTimeSource {
    /// L01, L03, L02 (any second factor), `promote` (a federated
    /// sign-in finished with a local second factor), or L05 step-up: a
    /// credential sui-id itself checked, at this moment.
    Credential,
    /// A federated sign-in where sui-id asked the provider for a fresh
    /// one, and the provider's `auth_time` confirmed it.
    ProviderConfirmed,
    /// A federated sign-in whose provider sent `auth_time`, but sui-id
    /// did not ask it to be fresh (or the provider did not confirm it
    /// was). The value may be older than the truth, but is not proof of
    /// a sign-in at this particular moment.
    ProviderReported,
    /// A federated sign-in whose provider sent no `auth_time` at all:
    /// the moment sui-id accepted the provider's answer, which can be
    /// newer than the truth.
    ProviderUnreported,
}

impl SignInTimeSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Credential => "credential",
            Self::ProviderConfirmed => "provider_confirmed",
            Self::ProviderReported => "provider_reported",
            Self::ProviderUnreported => "provider_unreported",
        }
    }

    /// Whether `authenticated_at` on a session with this source may
    /// satisfy a fresh-sign-in requirement (RFC 152 D1/D2): only a
    /// credential sui-id itself checked, or a federated sign-in the
    /// provider confirmed fresh on request — never a value that could
    /// be newer than the truth without that confirmation.
    pub fn meets_a_fresh_requirement(self) -> bool {
        matches!(self, Self::Credential | Self::ProviderConfirmed)
    }
}

impl std::str::FromStr for SignInTimeSource {
    type Err = crate::errors::StoreError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "credential" => Ok(Self::Credential),
            "provider_confirmed" => Ok(Self::ProviderConfirmed),
            "provider_reported" => Ok(Self::ProviderReported),
            "provider_unreported" => Ok(Self::ProviderUnreported),
            other => Err(crate::errors::StoreError::InvalidData(format!(
                "unknown sessions.authenticated_by: {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RefreshTokenRow {
    /// Opaque row identifier (16-byte CSPRNG, base64url-encoded).
    pub id: RefreshTokenId,
    pub user_id: UserId,
    pub client_id: ClientId,
    pub scope: String,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    /// Snapshot of the originating session's factors, propagated
    /// from the auth code at issuance and forward through every
    /// rotation. The refreshed ID token reports the *original*
    /// authentication, never a synthetic re-evaluation.
    pub auth_methods: Vec<sui_id_shared::AuthMethod>,
    /// Identifier of the rotation family this refresh token belongs
    /// to. The first refresh token issued for a given session
    /// (initial authorization-code exchange) has `family_id == id`.
    /// Each subsequent rotation copies the parent's `family_id`
    /// onto the new row. If a revoked token is later replayed, we
    /// revoke every row in the same family — see the refresh-grant
    /// flow in `sui_id_core::authorize`.
    pub family_id: FamilyId,
    /// The originating session's `authenticated_at`, propagated from the
    /// authorization code at issuance and forward through every rotation,
    /// never re-stamped (RFC 152 D2, Q6a) — the same rule `auth_methods`
    /// already follows, for the same reason.
    ///
    /// An `Option`, unlike [`AuthorizationCodeRow::auth_time`] and
    /// [`SessionRow::authenticated_at`]: every row from before migration
    /// `0056` is revoked, not deleted (so that a replay of one still hits
    /// the theft-detection path), and migration `0056` cannot invent a
    /// sign-in time for a row that never recorded one. `None` only ever
    /// reaches an *unrevoked* row if something has gone wrong — the read
    /// side treats that as `invalid_grant`, never as `now`.
    pub auth_time: Option<DateTime<Utc>>,
}

/// The result of issuing a new refresh token.
///
/// Separates the stored row (which never carries the plaintext) from the
/// single-use plaintext token returned to the caller at issuance time.
/// After `insert`, the caller is responsible for delivering `token` to
/// the client and then letting it drop (zeroize on drop).
#[derive(Debug)]
pub struct IssuedRefreshToken {
    /// The row as it was written to the database (no plaintext field).
    pub row: RefreshTokenRow,
    /// The plaintext token to hand to the client. Redacted from `Debug`.
    pub token: sui_id_shared::RawRefreshToken,
}

/// RFC 152 D5 (Q7): no `is_active`/`rotated_at` — which key signs, and
/// which are only published or already retired, is derived fresh every
/// time by [`crate::repos::signing_keys::choose_signer`], never stored.
#[derive(Debug, Clone)]
pub struct SigningKeyRow {
    pub id: SigningKeyId,
    pub algorithm: String,
    /// Sealed bytes of the private key (XChaCha20-Poly1305 of raw 32 bytes).
    pub private_key_enc: Vec<u8>,
    pub public_key: Vec<u8>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AuditLogRow {
    pub at: DateTime<Utc>,
    pub actor: Option<UserId>,
    pub action: String,
    pub target: Option<String>,
    pub result: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UserTotpRow {
    pub user_id: UserId,
    /// Sealed TOTP secret bytes (20 bytes when decrypted).
    pub secret_enc: Vec<u8>,
    pub enabled: bool,
    /// Sealed JSON array of Argon2id hashes (one per single-use recovery
    /// code). `None` if the user never generated recovery codes — which is
    /// a temporary state during initial enrolment.
    pub recovery_codes_enc: Option<Vec<u8>>,
    /// Most recently accepted RFC 6238 time step. Used to reject replays
    /// of the same 6-digit code within its 30-second window.
    pub last_used_step: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub confirmed_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone)]
pub struct LoginPendingMfaRow {
    pub id: sui_id_shared::ids::PendingMfaId,
    pub user_id: UserId,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone)]
pub struct UserWebauthnCredentialRow {
    pub id: sui_id_shared::ids::WebauthnCredentialId,
    pub user_id: UserId,
    /// Raw credential id bytes as the authenticator returned them.
    pub credential_id: Vec<u8>,
    /// Sealed `webauthn_rs::prelude::Passkey` (JSON).
    pub passkey_enc: Vec<u8>,
    pub nickname: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone)]
pub struct WebauthnPendingRow {
    pub id: sui_id_shared::ids::WebauthnPendingId,
    pub kind: WebauthnPendingKind,
    /// `None` for authentication ceremonies that started without a
    /// known user (e.g. discoverable-credential flows). Today we only
    /// drive authentication after the password step has identified the
    /// user, so this is always `Some` in practice.
    pub user_id: Option<UserId>,
    /// Opaque JSON the application layer hands back to webauthn-rs.
    pub state_json: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebauthnPendingKind {
    Register,
    Authenticate,
    /// A WebAuthn assertion ceremony driven from `/me/security/step-up`
    /// — the user is already signed in, and a successful finish
    /// stamps the session's `last_step_up_at` rather than minting a
    /// new session. Distinct from `Authenticate` so a pending row
    /// can never cross flows by accident. Stored as the literal
    /// string `step_up` in the `webauthn_pending.kind` column —
    /// migration 0013 widens the CHECK constraint to allow it.
    StepUp,
}

impl WebauthnPendingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Authenticate => "authenticate",
            Self::StepUp => "step_up",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "register" => Some(Self::Register),
            "authenticate" => Some(Self::Authenticate),
            "step_up" => Some(Self::StepUp),
            _ => None,
        }
    }
}

// ---------- SMTP configuration (v0.22.0) ----------

/// Connection-level TLS mode for the SMTP submission relay.
///
/// `wasm-smtp` requires TLS at the API surface, so a true "plain"
/// option is not exposed here. The two values map directly to the
/// adapter's two connect helpers:
/// `TokioTlsTransport::connect_implicit_tls` for `Implicit`, and
/// `TokioPlainTransport::connect` followed by
/// `SmtpClient::connect_starttls` for `StartTls`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpTlsMode {
    /// TLS-from-the-start, port 465. The transport handshakes TLS
    /// before any SMTP byte is exchanged.
    Implicit,
    /// Plaintext greeting then upgrade in-place after STARTTLS,
    /// port 587. The transport switches to TLS mid-session.
    StartTls,
}

impl SmtpTlsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Implicit => "implicit",
            Self::StartTls => "starttls",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "implicit" => Some(Self::Implicit),
            "starttls" => Some(Self::StartTls),
            _ => None,
        }
    }
}

/// Singleton row in `smtp_config`. The primary key is hard-coded
/// to `'singleton'` — there is only ever one effective SMTP
/// configuration. See migration 0014 for full rationale.
#[derive(Debug, Clone)]
pub struct SmtpConfigRow {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub tls_mode: SmtpTlsMode,
    pub username: Option<String>,
    /// Sealed XChaCha20-Poly1305 ciphertext over the SMTP
    /// password. AAD = `b"smtp.password"`. `None` when the
    /// relay does not require authentication.
    pub password_enc: Option<Vec<u8>>,
    pub from_address: String,
    pub from_name: Option<String>,
    /// Public origin sui-id is reachable at, used for
    /// constructing absolute URLs in outgoing mail (e.g. the
    /// password-reset link).
    pub base_url: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

// ---------- Password reset tokens (v0.22.0) ----------

/// Where a `password_reset_tokens` row came from (RFC 103 D2). Stored as the
/// string `'email' | 'web' | 'cli'` in `issued_via`, CHECK-constrained by
/// migration 0041.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetTokenOrigin {
    /// The forgot-password email flow; every row before migration 0041.
    Email,
    /// An administrator issued it in the admin panel.
    Web,
    /// The operator issued it with `sui-id admin issue-recovery-link`.
    Cli,
}

impl ResetTokenOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Web => "web",
            Self::Cli => "cli",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "email" => Some(Self::Email),
            "web" => Some(Self::Web),
            "cli" => Some(Self::Cli),
            _ => None,
        }
    }
}

/// One row in `password_reset_tokens`. The plaintext token never
/// touches the database; only its SHA-256 hash. See migrations 0015 and 0041.
#[derive(Debug, Clone)]
pub struct PasswordResetTokenRow {
    pub id: sui_id_shared::ids::PasswordResetTokenId,
    pub user_id: sui_id_shared::ids::UserId,
    pub token_hash: Vec<u8>,
    pub issued_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub consumed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub requester_ip: Option<String>,
    /// Where the token came from (RFC 103 D2).
    pub issued_via: ResetTokenOrigin,
    /// The administrator who issued a `Web` token; `None` for every other
    /// origin (the CHECK in migration 0041).
    pub issued_by: Option<sui_id_shared::ids::UserId>,
    /// Set when the token was invalidated without being used (RFC 103 D3).
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// One row in `email_verification_tokens`. The plaintext token never
/// touches the database; only its SHA-256 hash. See migration 0060
/// (RFC 101 R3).
#[derive(Debug, Clone)]
pub struct EmailVerificationTokenRow {
    pub id: sui_id_shared::ids::EmailVerificationTokenId,
    pub user_id: sui_id_shared::ids::UserId,
    pub token_hash: Vec<u8>,
    /// The normalized address this link was sent to. U42 refuses a link
    /// whose address no longer matches the account's current one (RFC 101
    /// R3's dispatch §3.4 step 4), read from here rather than re-derived.
    pub address_normalized: String,
    pub issued_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub consumed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Set when the token was invalidated without being used (e.g. a
    /// competing request, or the address changing since).
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub requester_ip: Option<String>,
}

/// One row in `email_change_requests`. The plaintext token never touches
/// the database; only its SHA-256 hash. See migration 0061 (RFC 101
/// series 2). A separate table from `email_verification_tokens`, for R3's
/// own reason: a verification token must never change an address, and a
/// change token must never verify the current one.
#[derive(Debug, Clone)]
pub struct EmailChangeRequestRow {
    pub id: sui_id_shared::ids::EmailChangeRequestId,
    pub user_id: sui_id_shared::ids::UserId,
    pub new_address: String,
    pub new_address_normalized: String,
    /// The address on the account when this change was asked for, read
    /// by the two notices to the old address (dispatch §3.3/§3.4) so they
    /// still name the right mailbox even if the account's address is
    /// written again before a notice is sent. `None` when there was no
    /// address yet.
    pub previous_address: Option<String>,
    pub token_hash: Vec<u8>,
    /// `None` for the person's own request; the administrator's user id
    /// when they started it (RFC 101 §6.3, RFC 150 §3).
    pub initiated_by: Option<sui_id_shared::ids::UserId>,
    pub issued_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub consumed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Set when the request was invalidated without being confirmed: a
    /// competing request, or an explicit cancel.
    pub cancelled_at: Option<chrono::DateTime<chrono::Utc>>,
    pub requester_ip: Option<String>,
}

/// HIBP (Pwned Passwords) check operational mode. Stored as the
/// string `'off' | 'warn' | 'block'` in `server_settings.hibp_mode`
/// (CHECK-constrained), see migration 0017.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HibpMode {
    /// No check performed; no outbound request made. The right
    /// setting for offline / air-gapped deployments.
    Off,
    /// Check performed; a hit is recorded as an audit event but
    /// the password is accepted. Default at install time.
    #[default]
    Warn,
    /// Check performed; a hit refuses the password.
    Block,
}

impl HibpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "warn" => Some(Self::Warn),
            "block" => Some(Self::Block),
            _ => None,
        }
    }

    /// `Off` < `Warn` < `Block` — the check's own strength, used to
    /// classify a change as weakening or strengthening (RFC 149 Q3b
    /// §2), never from anything the caller claims about itself.
    fn strength(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Warn => 1,
            Self::Block => 2,
        }
    }
}

/// RFC 149 Q3b §2: lowering the HIBP check weakens every account's
/// next password, and RFC 058 treats that as a dangerous action;
/// raising it, or leaving it alone, is not. `0.99.0` stage 1 §3.3:
/// the same three-way classification applies to the idle-session
/// timeout, the concurrent-session cap, and the password minimum
/// length — one shared type, not four copies of it. Each setting
/// keeps its own classifier function (below): the four differ in what
/// "weaker" means for their own value, never in what the three cases
/// mean once classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingChange {
    Unchanged,
    Strengthened,
    Weakened,
}

/// Classify a proposed `HibpMode` change. Pure, and total over every
/// pair of modes — a third mode added later still classifies, by its
/// own `strength()`, without this function changing.
pub fn classify_hibp_mode_change(old: HibpMode, new: HibpMode) -> SettingChange {
    match new.strength().cmp(&old.strength()) {
        std::cmp::Ordering::Equal => SettingChange::Unchanged,
        std::cmp::Ordering::Greater => SettingChange::Strengthened,
        std::cmp::Ordering::Less => SettingChange::Weakened,
    }
}

/// Shared by [`classify_idle_timeout_change`] and
/// [`classify_max_sessions_change`]: `0` (off, or uncapped) is the
/// weakest value either setting can hold — off to any enforced value
/// is a strengthening, any enforced value to off is a weakening.
/// Between two enforced (non-zero) values, the smaller one is the
/// stronger: a shorter idle timeout cuts a session off sooner, and a
/// lower session cap permits fewer of them.
fn classify_off_is_weakest(old: i64, new: i64) -> SettingChange {
    match (old == 0, new == 0) {
        (false, true) => SettingChange::Weakened,
        (true, false) => SettingChange::Strengthened,
        _ if old == new => SettingChange::Unchanged,
        _ if new < old => SettingChange::Strengthened,
        _ => SettingChange::Weakened,
    }
}

/// `0.99.0` stage 1 §3.3 (S03): classify a proposed idle-session
/// timeout change. See [`classify_off_is_weakest`].
pub fn classify_idle_timeout_change(old: i64, new: i64) -> SettingChange {
    classify_off_is_weakest(old, new)
}

/// `0.99.0` stage 1 §3.3 (S04): classify a proposed concurrent-session
/// cap change. See [`classify_off_is_weakest`].
pub fn classify_max_sessions_change(old: i64, new: i64) -> SettingChange {
    classify_off_is_weakest(old, new)
}

/// `0.99.0` stage 1 §3.3 (S11): classify a proposed password-minimum-
/// length change. Lower is weaker — no `0`/"off" sentinel, unlike
/// [`classify_idle_timeout_change`] and [`classify_max_sessions_change`].
pub fn classify_password_min_len_change(old: i64, new: i64) -> SettingChange {
    match new.cmp(&old) {
        std::cmp::Ordering::Equal => SettingChange::Unchanged,
        std::cmp::Ordering::Greater => SettingChange::Strengthened,
        std::cmp::Ordering::Less => SettingChange::Weakened,
    }
}

/// Pre-release repair 3: whether a submitted SMTP settings change may be
/// saved at once, or must be staged through confirmation and a fresh
/// step-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpSettingsDecision {
    Direct,
    Staged,
}

/// The fields of a submitted SMTP settings change that matter for
/// [`classify_smtp_settings_change`]. Borrows from the caller's own
/// form/payload rather than cloning them just to compare.
#[derive(Debug, Clone, Copy)]
pub struct SmtpSettingsSubmission<'a> {
    pub enabled: bool,
    pub host: &'a str,
    pub port: u16,
    pub tls_mode: SmtpTlsMode,
    pub username: Option<&'a str>,
    /// Whether the submitter typed a new password (the empty-field
    /// convention that means "keep the stored one" has already been
    /// resolved to `false` by the caller before this is built).
    pub password_typed: bool,
}

/// Decide whether `submitted` may overwrite `stored` immediately, or must
/// be staged (RFC 090's confirmation + a fresh step-up) first.
///
/// Staged is the default: a brand new destination (`stored` absent --
/// nothing is "equal" to a row that does not exist, so first
/// configuration always stages), a typed password, switching mail off,
/// or any difference among host/port/TLS mode/user name, all stage. The
/// only path to `Direct` is the single `if` below; every other outcome,
/// including one a submitted field this function does not yet compare
/// would reach, falls through to `Staged`.
pub fn classify_smtp_settings_change(
    stored: Option<&SmtpConfigRow>,
    submitted: &SmtpSettingsSubmission<'_>,
) -> SmtpSettingsDecision {
    let Some(stored) = stored else {
        return SmtpSettingsDecision::Staged;
    };
    if !submitted.password_typed
        && !(stored.enabled && !submitted.enabled)
        && stored.host.as_str() == submitted.host
        && stored.port == submitted.port
        && stored.tls_mode == submitted.tls_mode
        && stored.username.as_deref() == submitted.username
    {
        SmtpSettingsDecision::Direct
    } else {
        SmtpSettingsDecision::Staged
    }
}

/// Fix round 1, item 3: which of the four password sentences the SMTP
/// settings confirm page shows. `KeepsPasswordAndSends` must not be
/// chosen unless the sender will actually use the stored password --
/// which `mail.rs:278`'s own sign-in call requires a user name for, and
/// which switching mail off makes moot either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpPasswordNote {
    NewPassword,
    KeepsPasswordAndSends,
    KeepsPasswordNoSend,
    NoPassword,
}

/// Pure decision, one row of the fix round 1 §3 table per branch:
///
/// | typed | stored | mail on *and* a user name | sentence |
/// |---|---|---|---|
/// | yes | any | any | `NewPassword` |
/// | no | yes | yes | `KeepsPasswordAndSends` |
/// | no | yes | no | `KeepsPasswordNoSend` |
/// | no | no | any | `NoPassword` |
pub fn choose_smtp_password_note(
    password_will_change: bool,
    stored_password_present: bool,
    mail_enabled: bool,
    username_present: bool,
) -> SmtpPasswordNote {
    if password_will_change {
        SmtpPasswordNote::NewPassword
    } else if stored_password_present {
        if mail_enabled && username_present {
            SmtpPasswordNote::KeepsPasswordAndSends
        } else {
            SmtpPasswordNote::KeepsPasswordNoSend
        }
    } else {
        SmtpPasswordNote::NoPassword
    }
}

// ---------- Server settings (v0.23.0) ----------

/// Singleton row in `server_settings`. Holds process-wide settings
/// that an admin should be able to change without restarting the
/// server.
#[derive(Debug, Clone)]
pub struct ServerSettingsRow {
    /// BCP-47 language tag used as a fallback when no per-user,
    /// cookie, or Accept-Language preference matches a supported
    /// locale. Validated at the application layer to be one of the
    /// known `Locale` tags.
    pub default_lang: String,
    /// Pwned Passwords check mode. See [`HibpMode`].
    pub hibp_mode: HibpMode,
    /// Idle-session-timeout, in seconds. `0` means the feature is
    /// disabled (sessions only expire at their `expires_at`).
    /// Application-validated to be in `[0, 30 * 86400]` so a
    /// fat-fingered value does not silently exceed the absolute
    /// session ceiling.
    pub idle_session_timeout_secs: i64,
    /// Maximum simultaneous active sessions per user. `0` means
    /// the cap is disabled. When non-zero, a new login that would
    /// exceed the cap evicts the oldest existing session (FIFO).
    /// Application-validated to be in `[0, 1000]`.
    pub max_concurrent_sessions: i64,
    /// Hashed bearer token for the `/metrics` endpoint (RFC 006).
    /// `None` means no token has been generated; the bearer-token auth
    /// path is not available until the operator runs
    /// `sui-id admin rotate-metrics-token`.
    pub metrics_token_hash: Option<String>,
    /// RFC 151: the minimum character count a *new* password must
    /// meet (a reset, a self-service change, or an administrator's
    /// recovery link) — never below [`crate::commands::PASSWORD_MIN_LEN_FLOOR`].
    /// Existing passwords are not re-checked. Setup's first
    /// administrator and dev mode's seeded users do not read this row
    /// (migration 0055's own doc comment).
    pub password_min_len: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

// ── Email outbox (RFC 001) ───────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailOutboxState {
    Queued,
    Sending,
    Sent,
    Failed,
}

impl EmailOutboxState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Sending => "sending",
            Self::Sent => "sent",
            Self::Failed => "failed",
        }
    }
}

impl std::str::FromStr for EmailOutboxState {
    type Err = crate::errors::StoreError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "queued" => Ok(Self::Queued),
            "sending" => Ok(Self::Sending),
            "sent" => Ok(Self::Sent),
            "failed" => Ok(Self::Failed),
            other => Err(crate::errors::StoreError::InvalidData(format!(
                "unknown outbox state: {other:?}"
            ))),
        }
    }
}

/// A row in the `email_outbox` table. Both `recipient_enc` and `payload_enc`
/// are AAD-bound ciphertext sealed under the master key.
#[derive(Debug, Clone)]
pub struct EmailOutboxRow {
    pub id: EmailOutboxId,
    pub state: EmailOutboxState,
    /// Stable template identifier, e.g. `"forgot_password"`.
    pub template: String,
    pub recipient_enc: Vec<u8>,
    pub payload_enc: Vec<u8>,
    pub attempt_count: i64,
    pub next_attempt_at: DateTime<Utc>,
    pub last_error: Option<String>,
    /// BCP-47 locale tag resolved at enqueue time from the recipient's
    /// `preferred_lang`. `None` means "fall back to server default".
    pub locale: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// `federation_login_attempt.status` (RFC 096 :577-589, migration 0046).
/// Forward-only by protocol rule (RFC 096's own text), not by anything the
/// schema enforces: migration 0046's table `CHECK` only requires `status`
/// and `claimed_at` to *agree*, not that a row never returns to `pending`
/// (stage 1's review measured this directly). Single-use is stage 3's job,
/// with a conditional `UPDATE ... WHERE status = 'pending'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederationLoginAttemptStatus {
    Pending,
    Exchanging,
    Completed,
    Failed,
}

impl FederationLoginAttemptStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Exchanging => "exchanging",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

impl std::str::FromStr for FederationLoginAttemptStatus {
    type Err = crate::errors::StoreError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "exchanging" => Ok(Self::Exchanging),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            other => Err(crate::errors::StoreError::InvalidData(format!(
                "unknown federation_login_attempt status: {other:?}"
            ))),
        }
    }
}

/// `federation_login_attempt.purpose` (RFC 154 stage 2 §3.2, migration
/// 0062): whether an attempt is an ordinary sign-in, or a step-up
/// re-authentication on an existing session. The table's own `CHECK`
/// enforces that a `StepUp` row always carries `step_up_session_id` and
/// `step_up_user_id`, and a `SignIn` row never does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederationLoginAttemptPurpose {
    SignIn,
    StepUp,
}

impl FederationLoginAttemptPurpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::StepUp => "step_up",
        }
    }
}

impl std::str::FromStr for FederationLoginAttemptPurpose {
    type Err = crate::errors::StoreError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "sign_in" => Ok(Self::SignIn),
            "step_up" => Ok(Self::StepUp),
            other => Err(crate::errors::StoreError::InvalidData(format!(
                "unknown federation_login_attempt purpose: {other:?}"
            ))),
        }
    }
}

/// A row in the `federation_login_attempt` table (RFC 096 :577-589, migration
/// 0046). `pkce_verifier_sealed` is AAD-bound to `id`, `provider_id`,
/// `provider_config_version` and `provider_activation_generation` — all four
/// are columns on this same row, so the AAD is reconstructed from the row
/// rather than stored a second time (`repos::federation_login_attempt::
/// build_aad`).
#[derive(Debug, Clone)]
pub struct FederationLoginAttemptRow {
    pub id: sui_id_shared::ids::FederationLoginAttemptId,
    pub provider_id: sui_id_shared::ids::FederationProviderId,
    pub provider_config_version: i64,
    pub provider_activation_generation: i64,
    pub state_sha256: [u8; 32],
    pub nonce_sha256: [u8; 32],
    pub browser_binding_sha256: [u8; 32],
    pub pkce_verifier_sealed: Vec<u8>,
    pub exact_redirect_uri: String,
    pub next_path: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub status: FederationLoginAttemptStatus,
    pub claimed_at: Option<DateTime<Utc>>,
    /// Set by `federated_start` (RFC 152 Q6b, §3) when `next` carried an
    /// unexpired re-authentication marker matching this exact request:
    /// the moment sui-id asked the upstream provider for a fresh
    /// sign-in (`prompt=login&max_age=0`). `None` for an ordinary
    /// federated sign-in that was not asked to be fresh. Always `Some`
    /// for a `StepUp` attempt (migration 0062's own `CHECK`): a step-up
    /// always asks the provider for a fresh sign-in.
    pub fresh_requested_at: Option<DateTime<Utc>>,
    /// RFC 154 stage 2 §3.2. `SignIn` for every attempt before this
    /// stage, and for every ordinary sign-in since.
    pub purpose: FederationLoginAttemptPurpose,
    /// The session this step-up is re-authenticating. `None` for a
    /// `SignIn` attempt.
    pub step_up_session_id: Option<sui_id_shared::ids::SessionId>,
    /// The user this step-up is re-authenticating. `None` for a
    /// `SignIn` attempt.
    pub step_up_user_id: Option<sui_id_shared::ids::UserId>,
}

/// `federation_mfa_pending.status` (RFC 096 :731-732, migration 0047).
/// Added in stage 10a, the first reader: stage 9's own row type omitted
/// `status`/`failure_count` because nothing read a non-`pending` value
/// back yet (its doc said so explicitly, the same reasoning
/// `FederationLoginAttemptStatus`'s own addition followed). The
/// `FederatedMfaVerifier`'s binding gate (stage 10a) is that reader: it
/// must refuse a row that is no longer `pending` the same way it refuses
/// a wrong binding, so it needs to see which status a row is actually
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederationMfaPendingStatus {
    Pending,
    Completed,
    Exhausted,
    Invalidated,
}

impl FederationMfaPendingStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Completed => "completed",
            Self::Exhausted => "exhausted",
            Self::Invalidated => "invalidated",
        }
    }
}

impl std::str::FromStr for FederationMfaPendingStatus {
    type Err = crate::errors::StoreError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "completed" => Ok(Self::Completed),
            "exhausted" => Ok(Self::Exhausted),
            "invalidated" => Ok(Self::Invalidated),
            other => Err(crate::errors::StoreError::InvalidData(format!(
                "unknown federation_mfa_pending status: {other:?}"
            ))),
        }
    }
}

/// A row in the `federation_mfa_pending` table (RFC 096 :719-734,
/// migration 0047). `status` and `failure_count` are now full fields
/// (stage 10a) — previously omitted because `insert_within_tx` relied on
/// the table's own `DEFAULT`s ('pending', 0) and nothing read them back;
/// `insert_within_tx` now names them explicitly in its `INSERT` instead
/// of leaning on the `DEFAULT`s, the same way `FederationLoginAttemptRow`
/// always has for its own `status`. `primary_method` still has no field:
/// nothing reads it back yet, and it is pinned to a single value by the
/// table's own `CHECK` regardless of who writes it.
///
/// `continuation_sealed` is AAD-bound to `id`, `provider_id`,
/// `provider_config_version`, `provider_activation_generation` and
/// `user_id` — all five are columns on this same row
/// (`repos::federation_mfa_pending::build_aad`), the same reconstruct-
/// from-the-row convention `FederationLoginAttemptRow::pkce_verifier_sealed`
/// already uses.
///
/// `continuation_sealed` is `Option`, not `Vec<u8>` (stage 10a fix
/// round, R1): migration 0047's own table `CHECK` forces it `NULL` once
/// `status` leaves `'pending'` (":733-734 terminal rows retain no
/// usable continuation"), so a row type that cannot hold `None` cannot
/// represent a terminal row at all — `find_by_id` (stage 10a's own
/// first reader of a non-`pending` row) failed on every one, measured
/// directly: `Err(Db(InvalidColumnType(5, "continuation_sealed",
/// Null)))`. `insert_within_tx` still writes it `Some(..)` — that is
/// the only state it ever constructs.
#[derive(Debug, Clone)]
pub struct FederationMfaPendingRow {
    pub id: sui_id_shared::ids::FederationMfaPendingId,
    pub provider_id: sui_id_shared::ids::FederationProviderId,
    pub provider_config_version: i64,
    pub provider_activation_generation: i64,
    pub user_id: UserId,
    pub continuation_sealed: Option<Vec<u8>>,
    pub next_path: Option<String>,
    pub browser_binding_sha256: [u8; 32],
    pub csrf_binding_sha256: [u8; 32],
    pub failure_count: i64,
    pub status: FederationMfaPendingStatus,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// A row in the `federation_webauthn_ceremony` table (RFC 096 `:756-758`,
/// migration 0047) — one in-flight WebAuthn challenge bound to exactly
/// one `federation_mfa_pending` row (RFC 096-B1 stage 11, F06).
/// `provider_id`/`provider_config_version`/`provider_activation_generation`/
/// `user_id`/`pending_expires_at` are the composite `FOREIGN KEY`'s own
/// child-side columns — stored again here (not read only through the
/// join) so a consumer can check this row's own binding directly, and
/// the FK is what makes the stored copy *agree* with the parent row
/// rather than merely exist (migration 0047's own comment).
#[derive(Debug, Clone)]
pub struct FederationWebauthnCeremonyRow {
    pub id: sui_id_shared::ids::FederationWebauthnCeremonyId,
    pub pending_id: sui_id_shared::ids::FederationMfaPendingId,
    pub provider_id: sui_id_shared::ids::FederationProviderId,
    pub provider_config_version: i64,
    pub provider_activation_generation: i64,
    pub user_id: UserId,
    pub ceremony_state_sealed: Vec<u8>,
    pub rp_id: String,
    pub origin: String,
    pub created_at: DateTime<Utc>,
    pub pending_expires_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
