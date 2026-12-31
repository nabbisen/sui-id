//! Dev-mode startup orchestration.
//!
//! When sui-id is invoked with `--dev`, this module replaces the
//! interactive setup wizard with a one-shot, scripted seeding
//! pass: it constructs an in-memory (or operator-pinned) database,
//! runs `setup::create_initial_admin`, creates a small set of
//! test users, registers a small set of OIDC test clients, and
//! prints a summary describing every credential it just made.
//!
//! The whole point is to let a developer build a relying party
//! (RP) against sui-id without spending five minutes clicking
//! through the setup wizard before each clean run. The module is
//! deliberately *not* available in production: the sui-id binary
//! gates the entire path on the `--dev` flag and prints a stack
//! of warnings to stderr before it starts.
//!
//! ## What dev mode does NOT change
//!
//! - **Cryptography.** Argon2id, XChaCha20-Poly1305, Ed25519 JWT
//!   signing are all on. PKCE S256-only is enforced exactly as
//!   in production.
//! - **OIDC standards.** Discovery, JWKS, authorization code with
//!   PKCE, token endpoint, introspection, revocation, userinfo
//!   all behave identically.
//! - **`unsafe_code = forbid`.** Workspace-level invariant; not
//!   relaxed.
//! - **Migrations.** Same schema, same MAX_SCHEMA_VERSION.
//!
//! Things that ARE relaxed in dev mode (with operator-visible
//! warnings) are listed in `print_dev_warnings`.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::path::{Path, PathBuf};

use sui_id_core::admin::{
    CreateClientSpec, CreateUserSpec, create_client_as_system_principal, create_user,
    set_dev_client_secret,
};
use sui_id_core::setup::create_initial_admin;
use sui_id_core::time::SharedClock;
use sui_id_store::Database;
use sui_id_store::crypto::MasterKey;
use zeroize::Zeroize;

// ---------- Public seed API ----------

/// Published Base32 TOTP secret for the seeded dev-mode administrator
/// (RFC 155 item 9) -- the Base32 of the ASCII bytes `sui-id-dev-mode-
/// totp`, chosen to be typeable and recognisable, the same spirit as
/// `admin-admin-admin` below. Not a real secret: it is printed in
/// plain text on every dev-mode start.
pub const DEV_ADMIN_TOTP_SECRET_B32: &str = "ON2WSLLJMQWWIZLWFVWW6ZDFFV2G65DQ";

/// In-memory representation of one dev-mode admin/user/client
/// (parsed from a TOML seed file or derived from CLI flags or
/// the hardcoded defaults).
#[derive(Debug, Clone)]
pub struct DevSeed {
    pub admin: DevAdmin,
    pub users: Vec<DevUser>,
    pub clients: Vec<DevClient>,
}

#[derive(Debug, Clone)]
pub struct DevAdmin {
    pub username: String,
    pub password: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// RFC 155 D6 (`0.100.0`, item 9): a Base32 TOTP secret, enabled
    /// directly (see [`user_totp::seed_enabled`][seed]) so the seeded
    /// admin already holds a second factor -- every console account
    /// needs one (D2) and dev mode's whole point is a console reachable
    /// without clicking through enrolment first. Overridable by the
    /// seed's `[admin] totp_secret`, next to `password` above.
    ///
    /// [seed]: sui_id_store::repos::user_totp::seed_enabled
    pub totp_secret: String,
}

#[derive(Debug, Clone)]
pub struct DevUser {
    pub username: String,
    pub password: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub preferred_lang: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DevClient {
    /// Display label only — the actual `client_id` (a UUID) is
    /// assigned by `create_client` and surfaced in the seed
    /// summary. Dev mode prints the UUID, not this field, as the
    /// value to use as `client_id` in RPs.
    pub name: String,
    pub redirect_uris: Vec<String>,
    /// `None` for confidential clients (sui-id generates a fresh
    /// secret); `Some("")` for public clients (PKCE-only); any
    /// other `Some` for confidential with a caller-chosen secret
    /// (only honoured in dev mode for predictability).
    pub client_secret: Option<String>,
    pub allowed_scopes: String,
    pub post_logout_redirect_uris: Vec<String>,
}

impl Default for DevSeed {
    /// Hardcoded defaults: passwords are intentionally simple but
    /// 12+ characters (sui-id's password policy enforces a minimum
    /// length even in dev mode — we don't relax cryptographic
    /// posture for convenience). The pattern `<name>-<name>-<name>`
    /// is easy to remember and easy to type.
    fn default() -> Self {
        Self {
            admin: DevAdmin {
                username: "admin".into(),
                password: "admin-admin-admin".into(),
                email: Some("admin@example.test".into()),
                display_name: Some("Admin".into()),
                totp_secret: DEV_ADMIN_TOTP_SECRET_B32.into(),
            },
            users: vec![
                DevUser {
                    username: "alice".into(),
                    password: "alice-alice-alice".into(),
                    email: Some("alice@example.test".into()),
                    display_name: Some("Alice".into()),
                    preferred_lang: None,
                },
                DevUser {
                    username: "bob".into(),
                    password: "bob-bob-bob-bob".into(),
                    email: Some("bob@example.test".into()),
                    display_name: Some("Bob".into()),
                    preferred_lang: None,
                },
            ],
            clients: vec![DevClient {
                name: "Dev test client".into(),
                redirect_uris: vec![
                    "http://localhost:3000/callback".into(),
                    "http://localhost:5173/callback".into(),
                    "http://localhost:8000/callback".into(),
                ],
                client_secret: Some("test-secret".into()),
                allowed_scopes: "openid profile email".into(),
                post_logout_redirect_uris: vec![],
            }],
        }
    }
}

// ---------- TOML deserialisation ----------
//
// The TOML schema is intentionally close to but not identical to
// the runtime DevSeed struct: TOML conventions favour tables-of-
// arrays (`[[user]]`) and small lower-case field names. We use
// distinct struct names suffixed `Toml` so a future change to the
// runtime shape doesn't accidentally break TOML compatibility.

#[derive(Debug, Deserialize)]
struct DevSeedToml {
    admin: Option<DevAdminToml>,
    #[serde(default)]
    user: Vec<DevUserToml>,
    #[serde(default)]
    client: Vec<DevClientToml>,
}

#[derive(Debug, Deserialize)]
struct DevAdminToml {
    username: String,
    password: String,
    email: Option<String>,
    display_name: Option<String>,
    totp_secret: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DevUserToml {
    username: String,
    password: String,
    email: Option<String>,
    display_name: Option<String>,
    preferred_lang: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DevClientToml {
    /// Display label. The actual `client_id` (UUID) is assigned
    /// by sui-id and reported back in the seed summary.
    #[serde(default)]
    name: Option<String>,
    redirect_uris: Vec<String>,
    client_secret: Option<String>,
    #[serde(default)]
    allowed_scopes: Option<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    public: bool,
}

impl DevSeedToml {
    fn into_seed(self) -> DevSeed {
        let defaults = DevSeed::default();
        let admin = match self.admin {
            Some(a) => DevAdmin {
                username: a.username,
                password: a.password,
                email: a.email,
                display_name: a.display_name,
                totp_secret: a
                    .totp_secret
                    .unwrap_or_else(|| DEV_ADMIN_TOTP_SECRET_B32.into()),
            },
            None => defaults.admin,
        };
        let users = if self.user.is_empty() {
            defaults.users
        } else {
            self.user
                .into_iter()
                .map(|u| DevUser {
                    username: u.username,
                    password: u.password,
                    email: u.email,
                    display_name: u.display_name,
                    preferred_lang: u.preferred_lang,
                })
                .collect()
        };
        let clients = if self.client.is_empty() {
            defaults.clients
        } else {
            self.client
                .into_iter()
                .enumerate()
                .map(|(i, c)| {
                    let name = c.name.unwrap_or_else(|| format!("Dev client #{}", i + 1));
                    let allowed_scopes = c
                        .allowed_scopes
                        .unwrap_or_else(|| "openid profile email".into());
                    // `public = true` means "PKCE-only public client"
                    // (no secret); any explicit `client_secret` wins.
                    let client_secret = if c.public && c.client_secret.is_none() {
                        Some(String::new())
                    } else {
                        c.client_secret
                    };
                    DevClient {
                        name,
                        redirect_uris: c.redirect_uris,
                        client_secret,
                        allowed_scopes,
                        post_logout_redirect_uris: c.post_logout_redirect_uris,
                    }
                })
                .collect()
        };
        DevSeed {
            admin,
            users,
            clients,
        }
    }
}

/// Read a TOML seed file into a `DevSeed`. Returns the hardcoded
/// default for any field the file omits.
pub fn load_seed_from_toml(path: &Path) -> Result<DevSeed> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading dev-seed file {}", path.display()))?;
    let parsed: DevSeedToml = toml::from_str(&text)
        .with_context(|| format!("parsing dev-seed file {} as TOML", path.display()))?;
    Ok(parsed.into_seed())
}

/// Apply CLI flag overrides on top of an existing `DevSeed`.
/// Each `Some(_)` overwrites; `None` leaves the value alone.
pub struct DevFlagOverrides {
    pub admin_password: Option<String>,
    pub client_secret: Option<String>,
}

impl DevSeed {
    pub fn apply_overrides(&mut self, ovr: DevFlagOverrides) {
        if let Some(pw) = ovr.admin_password {
            self.admin.password = pw;
        }
        if let Some(cs) = ovr.client_secret
            && let Some(c) = self.clients.first_mut()
        {
            c.client_secret = Some(cs);
        }
    }
}

// ---------- Runtime: warnings + 0.0.0.0 confirmation ----------

/// Print the dev-mode warning header to stderr. Called once at
/// startup, before the seed is applied.
pub fn print_dev_warnings(bind: &str, seed_source: &str) {
    eprintln!("================================================================");
    eprintln!("  WARNING: sui-id is running in DEV MODE");
    eprintln!("  - Pre-seeded credentials are LISTED IN PLAIN TEXT below.");
    eprintln!("  - This mode MUST NOT be used in production.");
    eprintln!("  - HIBP off, cookie_secure off.");
    eprintln!("  - Bound to {bind}.");
    eprintln!("  - Seed source: {seed_source}");
    eprintln!("================================================================");
}

/// Print a per-credential summary after seeding succeeds.
/// The dev summary's lines, in print order -- a plain `Vec<String>` so
/// a caller (a test, in particular) can extract one, such as the
/// printed `admin totp (base32)` line, without parsing stderr or
/// duplicating a secret already known elsewhere. `print_seed_summary`
/// is a thin `eprintln!` loop over this; the two can never print
/// different things because there is only the one place that builds
/// them.
pub async fn seed_summary_lines(
    seed: &DevSeed,
    outcome: &SeedOutcome,
    listen_addr: &str,
) -> Vec<String> {
    // RFC 047: tab-separated dev summary for easy terminal triple-click copy.
    let mut lines = vec![
        "==== sui-id dev summary =============================".to_string(),
        format!("listen\thttp://{listen_addr}"),
        format!("admin\t{}:{}", seed.admin.username, seed.admin.password),
        format!("admin totp (base32)\t{}", seed.admin.totp_secret),
    ];
    if let Some(secret) = sui_id_core::totp::base32_decode(&seed.admin.totp_secret) {
        lines.push(format!(
            "admin totp (otpauth)\t{}",
            sui_id_core::totp::otpauth_uri("sui-id", &seed.admin.username, &secret).await
        ));
    }
    for u in &seed.users {
        lines.push(format!("user\t{}:{}", u.username, u.password));
    }
    for c in &outcome.clients {
        let secret_part = c.client_secret.as_deref().unwrap_or("(public)");
        let uris = c.redirect_uris.join(",");
        lines.push(format!(
            "client\t{}\t{}\t{}\t{}",
            c.name, c.client_id, secret_part, uris
        ));
    }
    lines.push("=====================================================".to_string());
    lines.push(format!(
        "OIDC discovery:\thttp://{listen_addr}/.well-known/openid-configuration"
    ));
    lines.push(format!("Admin console: \thttp://{listen_addr}/admin"));
    lines
}

pub async fn print_seed_summary(seed: &DevSeed, outcome: &SeedOutcome, listen_addr: &str) {
    eprintln!();
    for line in seed_summary_lines(seed, outcome, listen_addr).await {
        eprintln!("{line}");
    }
}

/// Prompt for `yes` confirmation when binding to an
/// externally-reachable address. Reads from stdin; returns Err
/// (aborted) if the operator types anything other than `yes`.
///
/// The reason for stricter handling than a plain warning: dev mode
/// already promises ephemeral data and weak defaults. Letting it
/// bind to `0.0.0.0` without an explicit "yes" makes it too easy
/// for someone running `sui-id dev --bind 0.0.0.0` from a
/// shell history command to expose plaintext credentials to a
/// LAN they didn't expect to be on.
pub fn confirm_external_bind(bind: &str) -> Result<()> {
    use std::io::{BufRead, Write};
    let mut stderr = std::io::stderr();
    eprintln!();
    eprintln!("================================================================");
    eprintln!("  WARNING: --bind {bind} exposes dev-mode sui-id beyond");
    eprintln!("  127.0.0.1. Plaintext seed credentials WILL be reachable from");
    eprintln!("  every host on your network. This is almost never what you");
    eprintln!("  want; reasons it might be (Docker container, LAN demo, ...)");
    eprintln!("  are the operator's responsibility.");
    eprintln!("================================================================");
    write!(stderr, "Type 'yes' to continue: ").ok();
    stderr.flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("reading dev-bind confirmation from stdin")?;
    if line.trim() != "yes" {
        bail!("aborted (no 'yes' confirmation for non-loopback dev-bind)");
    }
    Ok(())
}

// ---------- Database construction ----------

/// Open a fresh in-memory database, or open the given path
/// (creating it if it does not exist). Both paths use a freshly
/// generated `MasterKey` — dev mode does not persist a key file
/// because the data is meant to be ephemeral; a `--dev-db PATH`
/// across restarts would re-seed under a *new* master key, which
/// would not decrypt any prior ciphertext, so the previous file is
/// wiped on reopen by truncation.
///
/// RFC 097 stage 3 fix 1: that truncation used to run on *any*
/// pre-existing file at `PATH`, with no check at all -- `sui-id dev
/// --db ~/notes.txt` deleted `notes.txt`. The rule now is "dev
/// deletes only what dev made": every file `dev` creates is stamped
/// with a mark in `sui_meta` right after it opens, before anything
/// is seeded, and a later run at the same path only removes the
/// file (and its `-wal`/`-shm` siblings) if that mark is present. An
/// empty file is accepted without the check (there is nothing in it
/// to protect). Anything else is left exactly as it is, and `dev`
/// exits before seeding or listening.
pub async fn open_dev_db(path: Option<&Path>) -> Result<Database> {
    let key = MasterKey::generate();
    match path {
        None => Database::open_in_memory(key).context("opening in-memory dev database"),
        Some(p) => {
            if p.exists() {
                let metadata = std::fs::metadata(p)
                    .with_context(|| format!("reading metadata of {}", p.display()))?;
                // Only a regular file is ever opened to check for the
                // mark: opening a named pipe (or any other special
                // file) blocks on a peer that will never arrive, and
                // "empty" is a length of 0 that a pipe or a device
                // also reports without holding any data.
                let is_regular_file = metadata.file_type().is_file();
                let is_empty_regular_file = is_regular_file && metadata.len() == 0;
                let has_mark =
                    is_regular_file && sui_id_store::dev_mode_marker::path_has_dev_mode_mark(p);
                if !is_empty_regular_file && !has_mark {
                    bail!(
                        "{} already exists and has no mark that `sui-id dev` made it, so it \
                         was left as it is. Choose another path, or delete the file yourself.",
                        p.display()
                    );
                }
                for suffix in ["", "-wal", "-shm"] {
                    let mut sidecar = p.as_os_str().to_owned();
                    sidecar.push(suffix);
                    let sidecar = Path::new(&sidecar);
                    if sidecar.exists() {
                        std::fs::remove_file(sidecar)
                            .with_context(|| format!("removing stale {}", sidecar.display()))?;
                    }
                }
            }
            let db = Database::open(p, key).context("opening pinned dev database")?;
            sui_id_store::dev_mode_marker::mark_dev_mode_made(&db)
                .await
                .context("marking the dev database as made by `sui-id dev`")?;
            Ok(db)
        }
    }
}

// ---------- Seeding orchestration ----------

/// Outcome of `apply_seed`. Holds the freshly-created admin's
/// `UserId` (passed as the `actor` for subsequent admin
/// operations), plus the actual `client_id` (UUID) and effective
/// `client_secret` for each created client so the caller can
/// print an accurate seed summary.
pub struct SeedOutcome {
    pub admin_user_id: sui_id_shared::ids::UserId,
    pub clients: Vec<SeededClient>,
}

pub struct SeededClient {
    /// The UUID-shaped `client_id` assigned by `create_client`.
    /// This is what an RP puts in its config as `client_id`.
    pub client_id: sui_id_shared::ids::ClientId,
    /// Display label from the seed input.
    pub name: String,
    /// `Some("...")` for confidential clients (either the
    /// caller-supplied secret or the auto-generated one);
    /// `None` for public clients (PKCE-only, no secret).
    pub client_secret: Option<String>,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: String,
}

/// Run the full dev-mode seed against `db`, using `setup_token`
/// for the initial-admin creation step.
pub async fn apply_seed(
    db: &Database,
    clock: &SharedClock,
    setup_token: &str,
    seed: &DevSeed,
) -> Result<SeedOutcome> {
    // Dev mode seeds the DB directly and never runs the breach check
    // (RFC 104 D9's "absent means absent").
    let created = create_initial_admin(
        db,
        clock,
        setup_token,
        setup_token,
        &seed.admin.username,
        &seed.admin.password,
        seed.admin.display_name.as_deref(),
        seed.admin.email.as_deref(),
        false,
        false,
    )
    .await
    .context("creating dev-mode admin")?;
    let admin_id = created.user_id;

    // RFC 155 D6/item 9: the seeded admin already holds a second
    // factor, enabled directly (not through U12's step-up-gated
    // `confirm_enrollment`) -- same reasoning as `update_hibp_mode`
    // just below: a starting condition, not an administrator's own
    // decision. Without this, every call below that needs an
    // `AdminActor` would refuse at the door (RFC 155 D2).
    let mut totp_secret = sui_id_core::totp::base32_decode(&seed.admin.totp_secret)
        .context("decoding dev-mode admin totp_secret as Base32")?;
    sui_id_store::repos::user_totp::seed_enabled(db, admin_id, &totp_secret, clock.now())
        .await
        .context("seeding dev-mode admin totp_secret")?;
    totp_secret.zeroize();

    // RFC 149 Q3b §7 item 3: the three dev-mode claims ("HIBP off") were
    // false — nothing ever wrote `hibp_mode`, so it stayed at the
    // column's own default, `warn`. Writing it directly, not through
    // the audited `S02`/`change_hibp_mode`: seeding is provisioning a
    // starting condition, not an administrator's decision about it —
    // the same reasoning RFC 115 D6 (below, for the seeded users' own
    // credentials) already gives for a direct write outside the
    // command built for a human's own choice. It can still be changed
    // from Sign-in settings until the next start, since the dev
    // database is fresh each one.
    sui_id_store::repos::server_settings::update_hibp_mode(
        db,
        sui_id_store::models::HibpMode::Off,
        clock.now(),
    )
    .await
    .context("seeding dev-mode hibp_mode=off")?;

    for u in &seed.users {
        let created = create_user(
            db,
            clock,
            &sui_id_core::actor::Actor::from_session(
                admin_id,
                sui_id_store::models::Role::Admin,
                sui_id_shared::ids::SessionId::new(),
                // RFC 155 D2: seeded above, so this is not a guess.
                true,
            )
            .into_admin()
            .unwrap_or_else(|_| unreachable!("dev-mode initial admin must be admin")),
            CreateUserSpec {
                username: &u.username,
                display_name: u.display_name.as_deref(),
                email: u.email.as_deref(),
                is_admin: false,
            },
        )
        .await
        .with_context(|| format!("creating dev-mode user {:?}", u.username))?;
        // RFC 115 D6: **the named exception.** `--dev` seeds fixture users
        // whose passwords are printed for the developer, so it is the one
        // place a password is chosen by someone other than its holder. It
        // cannot use a `#[cfg(test)]` helper (this is a runtime flag in the
        // production binary), so it writes the credential itself, after the
        // audited U01, as a second step. The structural test in
        // `tests/e2e/r115_stage2.rs` pins this file as the only allowed
        // writer of `credentials` outside `sui-id-core`'s setup and the
        // registry's commands; this is not a production path and never runs
        // without `--dev`.
        sui_id_core::password::check_password_policy(
            &u.password,
            // dev_mode always runs at Development level
            sui_id_core::security::SecurityLevel::Development.password_min_len(),
        )
        .with_context(|| format!("dev-mode user {:?}: password policy", u.username))?;
        sui_id_store::repos::credentials::upsert(
            db,
            &sui_id_store::models::CredentialRow {
                user_id: created.id,
                password_hash: sui_id_core::password::hash_password(&u.password)
                    .await
                    .with_context(|| format!("hashing dev-mode password for {:?}", u.username))?,
                updated_at: clock.now(),
            },
        )
        .await
        .with_context(|| format!("setting dev-mode password for {:?}", u.username))?;
    }

    let mut seeded_clients = Vec::with_capacity(seed.clients.len());
    for c in &seed.clients {
        // `confidential = false` is sui-id's signal for PKCE-only
        // public clients. An explicit empty string for the secret
        // means "public"; any other value means "confidential
        // with caller-chosen secret".
        let confidential = !matches!(c.client_secret.as_deref(), Some(""));
        // dev_mode seeds always rebuild after; pass a throwaway cache since
        // dev_mode runs before the main AppState is wired up.
        let _dev_caches = sui_id_core::cache::Caches::new();
        // RFC 156 D4: seed clients have no administrator session to step
        // up, so they are created as the system principal, not through a
        // fabricated `AdminActor`/session that `create_client`'s own
        // step-up re-check would (correctly) refuse.
        let created_client = create_client_as_system_principal(
            db,
            clock,
            CreateClientSpec {
                name: &c.name,
                redirect_uris: &c.redirect_uris,
                confidential,
                allowed_scopes: &c.allowed_scopes,
                post_logout_redirect_uris: &c.post_logout_redirect_uris,
                consent_policy: sui_id_store::models::ConsentPolicy::default(),
                homepage_uri: None,
                privacy_policy_uri: None,
                tos_uri: None,
            },
            &_dev_caches,
        )
        .await
        .with_context(|| format!("creating dev-mode client {:?}", c.name))?;

        // The runtime API auto-generates a secret for confidential
        // clients. For dev-mode predictability we want the
        // operator-supplied secret in the row; patch it in via
        // a dedicated repo helper. (Public clients receive no
        // secret either way, so the patch is skipped.)
        let effective_secret = if confidential {
            match c.client_secret.as_deref() {
                Some(custom) if !custom.is_empty() => {
                    let hash = sui_id_core::password::hash_password(custom)
                        .await
                        .context("hashing dev-mode client_secret")?;
                    // `set_dev_client_secret` (C08) is not a step-up-gated
                    // command -- unlike `create_client`, it still takes an
                    // `AdminActor`, so a throwaway one is built for this
                    // call only.
                    let dev_admin_actor = sui_id_core::actor::Actor::from_session(
                        admin_id,
                        sui_id_store::models::Role::Admin,
                        sui_id_shared::ids::SessionId::new(),
                        // RFC 155 D2: seeded in `apply_seed`, above.
                        true,
                    )
                    .into_admin()
                    .unwrap_or_else(|_| unreachable!("dev-mode initial admin must be admin"));
                    set_dev_client_secret(db, &dev_admin_actor, created_client.row.id, &hash)
                        .await
                        .context("patching dev-mode client_secret_hash")?;
                    Some(custom.to_owned())
                }
                _ => created_client.generated_secret.clone(),
            }
        } else {
            None
        };

        seeded_clients.push(SeededClient {
            client_id: created_client.row.id,
            name: c.name.clone(),
            client_secret: effective_secret,
            redirect_uris: c.redirect_uris.clone(),
            allowed_scopes: c.allowed_scopes.clone(),
        });
    }

    Ok(SeedOutcome {
        admin_user_id: admin_id,
        clients: seeded_clients,
    })
}

// ---------- Utility ----------

/// Resolve `sui-id dev`'s `--seed` CLI arg + `--admin-password` etc.
/// into a final `DevSeed`. Order: TOML (if provided) overrides
/// hardcoded defaults; flag overrides apply on top of the
/// resulting seed.
pub fn resolve_seed(
    seed_path: Option<&Path>,
    overrides: DevFlagOverrides,
) -> Result<(DevSeed, String)> {
    let (mut seed, source) = match seed_path {
        Some(p) => (
            load_seed_from_toml(p)?,
            format!("TOML file {}", p.display()),
        ),
        None => (DevSeed::default(), "hardcoded defaults".to_owned()),
    };
    seed.apply_overrides(overrides);
    Ok((seed, source))
}

#[allow(dead_code)]
fn _seed_path_must_be_path(_: PathBuf) {}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "dev_mode/tests.rs"]
mod tests;
