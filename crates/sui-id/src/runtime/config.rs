//! Configuration loading.
//!
//! The on-disk config is a single `sui-id.toml`. We deliberately do not
//! support layered include files or environment overrides for everything;
//! this matches the project's "few moving parts" philosophy. Two settings
//! that *must* live outside the file are the master encryption key (per the
//! spec's prohibition on plaintext secrets in config) and an optional setup
//! token override.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    /// RFC 005: configured external user-sources (LDAP, …).
    /// Each entry corresponds to one `[[user_sources]]` block in the config file.
    #[serde(default)]
    pub user_sources: Vec<UserSourceConfig>,
    /// RFC 004: upstream OIDC federation providers.
    /// Each entry corresponds to one `[[federation_providers]]` block.
    #[serde(default)]
    pub federation_providers: Vec<FederationProviderConfig>,
    #[serde(default)]
    pub tokens: TokensConfig,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub security: SecurityConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// `host:port` to listen on.
    pub listen_addr: String,
    /// External URL used as the OIDC `issuer`.
    pub issuer: String,
    /// Whether the cookie should be marked `Secure` (set this true behind HTTPS).
    #[serde(default)]
    pub cookie_secure: bool,
    /// CIDR ranges of reverse proxies whose `X-Forwarded-For` header should
    /// be trusted. Empty = always use the socket peer. See `sui-id.example.toml`
    /// for guidance.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Enable the Prometheus `/metrics` endpoint (RFC 006).
    /// Default: `false`. When `false` the route is not registered and
    /// returns 404 so that the endpoint's existence is not leaked.
    #[serde(default)]
    pub metrics_enabled: bool,
    /// Optional separate listen address for the `/metrics` endpoint.
    /// Empty string (the default) mounts `/metrics` on the same listener
    /// as the main application. Set to e.g. `"127.0.0.1:9090"` to bind
    /// a private management port (strongly recommended for production).
    /// Must be an `IP:port`, and must not overlap `listen_addr`; when set,
    /// `/metrics` is served there and *only* there -- the main listener
    /// never serves it, even with a valid token.
    #[serde(default)]
    pub metrics_listen_addr: String,
}

/// Where `/metrics` is served (RFC 006). The one place that decides this;
/// `validate`, `build_router` and `serve` all go through it, so no other
/// code reads `metrics_enabled` or `metrics_listen_addr` to decide placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricsPlacement {
    /// `metrics_enabled = false`: `/metrics` is not mounted anywhere.
    Off,
    /// `metrics_listen_addr` is empty: mounted on the main listener, as before.
    MainListener,
    /// `metrics_listen_addr` is set: mounted there, and only there.
    OwnListener(std::net::SocketAddr),
}

impl ServerConfig {
    /// Where `/metrics` is served, or an error if `metrics_listen_addr` is
    /// set but malformed or overlaps `listen_addr`. The address is checked
    /// only when `metrics_enabled = true`, so an unused stray value does
    /// not stop an upgrade.
    pub fn metrics_placement(&self) -> anyhow::Result<MetricsPlacement> {
        if !self.metrics_enabled {
            return Ok(MetricsPlacement::Off);
        }
        if self.metrics_listen_addr.is_empty() {
            return Ok(MetricsPlacement::MainListener);
        }
        let parse = |key: &str, value: &str| {
            value.parse::<std::net::SocketAddr>().map_err(|_| {
                anyhow::anyhow!(
                    "server.{key} must be an IP address and a port, such as \"127.0.0.1:9091\"; got {value:?}"
                )
            })
        };
        let metrics = parse("metrics_listen_addr", &self.metrics_listen_addr)?;
        let main = parse("listen_addr", &self.listen_addr)?;
        // Overlap is the same non-zero port, with equal IPs (canonicalised,
        // so an IPv4-mapped IPv6 address matches its IPv4 form) or either
        // IP unspecified. Binding alone would not catch this on every
        // platform: some allow a specific address beside a wildcard one,
        // and /metrics would then take the main listener's loopback traffic.
        let (m, l) = (metrics.ip().to_canonical(), main.ip().to_canonical());
        if metrics.port() != 0
            && metrics.port() == main.port()
            && (m == l || m.is_unspecified() || l.is_unspecified())
        {
            anyhow::bail!(
                "server.metrics_listen_addr ({metrics}) overlaps server.listen_addr ({main}); \
                 give /metrics its own port, or leave metrics_listen_addr empty to serve it on the main listener"
            );
        }
        Ok(MetricsPlacement::OwnListener(metrics))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// Path to the SQLite database.
    pub db_path: PathBuf,
    /// Path to a file holding the base64-encoded 32-byte master key.
    /// Used when the `SUI_ID_MASTER_KEY` environment variable is not set.
    /// On first start the file is created with permissions `0600`.
    pub key_file: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokensConfig {
    #[serde(default = "default_access_lifetime_secs")]
    pub access_lifetime_secs: i64,
    #[serde(default = "default_id_token_lifetime_secs")]
    pub id_token_lifetime_secs: i64,
    #[serde(default = "default_refresh_lifetime_secs")]
    pub refresh_lifetime_secs: i64,
}

// Per-field defaults, so a `[tokens]` table that sets only some lifetimes
// keeps the documented defaults for the rest. Without them only an absent
// table defaulted, and any partial table failed with `missing field`.
fn default_access_lifetime_secs() -> i64 {
    15 * 60
}
fn default_id_token_lifetime_secs() -> i64 {
    15 * 60
}
fn default_refresh_lifetime_secs() -> i64 {
    14 * 24 * 60 * 60
}

impl Default for TokensConfig {
    fn default() -> Self {
        Self {
            access_lifetime_secs: default_access_lifetime_secs(),
            id_token_lifetime_secs: default_id_token_lifetime_secs(),
            refresh_lifetime_secs: default_refresh_lifetime_secs(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    /// `fmt` (human-readable) or `json` (one JSON object per line).
    #[serde(default = "default_log_format")]
    pub format: String,
    /// `tracing-subscriber` env-filter expression.
    #[serde(default = "default_log_filter")]
    pub filter: String,
    /// Emit one INFO line per HTTP request (method, path, status, request-id).
    ///
    /// Defaults to `false` in production. Set to `true` here or use
    /// `--dev` (which enables it automatically) to see requests arrive.
    #[serde(default)]
    pub access_log: bool,
    /// If set, write all log output to a daily-rotated file at this path
    /// (in addition to stderr). The path is a directory; log files are
    /// named `sui-id.YYYY-MM-DD.log`.
    ///
    /// When `None` (the default), only stderr is used.
    #[serde(default)]
    pub file: Option<PathBuf>,
}

fn default_log_format() -> String {
    "fmt".into()
}

fn default_log_filter() -> String {
    "info,sui_id=info,sui_id_core=info,sui_id_store=info".into()
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            format: default_log_format(),
            filter: default_log_filter(),
            access_log: false,
            file: None,
        }
    }
}

/// Security-policy knobs. Currently the only setting is the maximum
/// time an account remains locked after repeated failed sign-ins;
/// future settings (password-policy parameters, rate-limit
/// thresholds, …) will land here too.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(Default)]
pub struct SecurityConfig {
    /// Cap on the auto-unlock interval used at the top of the
    /// progressive-backoff curve. After enough consecutive failures,
    /// the account is locked for *up to* this long; an admin can
    /// still unlock manually with `sui-id admin unlock-user`.
    ///
    /// The value is read from a small set of allowed durations so
    /// that an operator picking "12h" by hand cannot accidentally
    /// type "1h" or "120h"; see [`MaxLockoutDuration`]. Defaults to
    /// 24 hours.
    #[serde(default)]
    pub max_lockout: MaxLockoutDuration,
}

/// Allowed maximum-lockout settings. A small, hand-picked set rather
/// than an arbitrary integer: each value is operationally meaningful
/// (an over-business-hours cooldown, a one-business-day cooldown, a
/// weekend cooldown). The cap of 48 hours is deliberate — locking
/// past two days is more likely to lock out a real user
/// (post-vacation, post-weekend) than to deter an attacker, who has
/// long given up by then.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum MaxLockoutDuration {
    #[serde(rename = "15min")]
    FifteenMinutes,
    #[serde(rename = "1h")]
    OneHour,
    #[serde(rename = "4h")]
    FourHours,
    #[serde(rename = "12h")]
    TwelveHours,
    #[serde(rename = "24h")]
    #[default]
    TwentyFourHours,
    #[serde(rename = "48h")]
    FortyEightHours,
}

impl MaxLockoutDuration {
    /// The duration as a count of seconds. Used to compute
    /// `users.locked_until`. **Nothing stamps a `Retry-After` on a locked
    /// response**, and nothing may: the sign-in form's single generic refusal
    /// is what keeps a lock invisible to an unauthenticated visitor (RFC 118
    /// D6). `Retry-After` exists only on the per-IP rate limiter's 429.
    pub fn as_secs(self) -> i64 {
        match self {
            Self::FifteenMinutes => 15 * 60,
            Self::OneHour => 60 * 60,
            Self::FourHours => 4 * 60 * 60,
            Self::TwelveHours => 12 * 60 * 60,
            Self::TwentyFourHours => 24 * 60 * 60,
            Self::FortyEightHours => 48 * 60 * 60,
        }
    }

    /// Human-readable label for the duration, used by the settings
    /// admin page. Matches the wire form an operator would write
    /// in `sui-id.toml`.
    pub fn label(self) -> &'static str {
        match self {
            Self::FifteenMinutes => "15m",
            Self::OneHour => "1h",
            Self::FourHours => "4h",
            Self::TwelveHours => "12h",
            Self::TwentyFourHours => "24h",
            Self::FortyEightHours => "48h",
        }
    }
}

/// The three-part guidance a missing configuration file prints (RFC 148
/// §4/O2b §3): what is missing and where, how to create one (`sui-id
/// init`, either profile), and where to read more. One function so
/// `Config::load`'s own `NotFound` case and `cli::first_run`'s bare,
/// no-`Error:`-prefix first-run print (RFC 148 §4: a service unit or
/// script never prompts, and reads this unwrapped, not through
/// `anyhow`'s own `{:?}`) can never say two different things.
pub(crate) fn missing_config_guidance(path: &Path) -> String {
    format!(
        "no configuration found at {}.\n  Create one:  sui-id init                (a local trial)\n               sui-id init --production   (a production template)\n  Reference:   {}",
        path.display(),
        sui_id_web::github_doc_url!("docs/src/reference/configuration.md"),
    )
}

impl Config {
    /// Read and parse a TOML configuration file.
    ///
    /// RFC 147 §3: the one place every caller (the server's own start,
    /// and every `cli.rs` subcommand that needs a config) goes through,
    /// so the not-found case is split here, once, for all of them —
    /// whatever the actual caller count is at any given time, not the
    /// ten the dispatch counted. Only `NotFound` changes; a file that
    /// exists but cannot be read, or does not parse, keeps its current
    /// message, since those are different problems with their own
    /// actionable detail already in `e`.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let body = std::fs::read_to_string(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!(missing_config_guidance(path))
            } else {
                anyhow::anyhow!("failed to read config {}: {e}", path.display())
            }
        })?;
        let cfg: Config = toml::from_str(&body)
            .map_err(|e| anyhow::anyhow!("failed to parse config {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Reasonable defaults useful for first-run output and tests.
    pub fn sample() -> Self {
        Self {
            user_sources: vec![],
            federation_providers: vec![],
            server: ServerConfig {
                metrics_enabled: bool::default(),
                metrics_listen_addr: String::default(),
                listen_addr: "127.0.0.1:8801".into(),
                issuer: "http://127.0.0.1:8801".into(),
                cookie_secure: false,
                trusted_proxies: Vec::new(),
            },
            storage: StorageConfig {
                db_path: PathBuf::from("./sui-id.sqlite"),
                key_file: PathBuf::from("./sui-id.key"),
            },
            tokens: TokensConfig::default(),
            log: LogConfig::default(),
            security: SecurityConfig::default(),
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        self.server.metrics_placement()?;
        if self.tokens.access_lifetime_secs <= 0 {
            anyhow::bail!("tokens.access_lifetime_secs must be positive");
        }
        if self.tokens.refresh_lifetime_secs <= self.tokens.access_lifetime_secs {
            anyhow::bail!("tokens.refresh_lifetime_secs should exceed access_lifetime_secs");
        }
        if !self.server.issuer.starts_with("http://") && !self.server.issuer.starts_with("https://")
        {
            anyhow::bail!("server.issuer must be an absolute http(s) URL");
        }
        for cidr in &self.server.trusted_proxies {
            crate::ipnet::Cidr::parse(cidr).map_err(|e| {
                anyhow::anyhow!("invalid CIDR in server.trusted_proxies: {cidr:?} ({e})")
            })?;
        }
        // RFC 096-B2 S2a Part B: one validator, not two. Every rule RFC
        // 096's Provider trust configuration table states is now in
        // `sui_id_store::federation_policy::FederationTrustPolicy::new`
        // (which also reads a stored row back through the same rules);
        // this loop only parses `provision_mode` first (also fallibly,
        // RFC 096-B2 S2a) and prefixes every refusal with the provider's
        // slug, matching this file's own existing message style.
        // The slug is a URL path segment (`/auth/federated/{slug}/start`,
        // and the login page's button links to it), so it is held to what
        // the configuration reference already promised ("lowercase
        // alphanumeric with optional hyphens"), and must name one provider
        // only. Enforced since the S5b review; until then it was only
        // documented.
        let mut seen_slugs = std::collections::BTreeSet::new();
        for provider in &self.federation_providers {
            let slug = &provider.slug;
            if slug.is_empty()
                || slug.len() > 64
                || !slug
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                anyhow::bail!(
                    "federation_provider[{slug:?}]: slug must be 1-64 characters of lowercase \
                     letters, digits and '-' (it is part of the sign-in URL)"
                );
            }
            if !seen_slugs.insert(slug.as_str()) {
                anyhow::bail!(
                    "federation_provider[{slug}]: slug is used by more than one \
                     [[federation_providers]] block; each provider needs its own"
                );
            }
        }
        for provider in &self.federation_providers {
            let provision_mode = sui_id_store::models::ProvisionMode::try_parse(
                &provider.provision_mode,
            )
            .map_err(|e| {
                anyhow::anyhow!(
                    "federation_provider[{}]: provision_mode: {e}",
                    provider.slug
                )
            })?;
            let algs: Vec<&str> = provider.id_token_algs.iter().map(String::as_str).collect();
            let origins: Vec<&str> = provider
                .allowed_origins
                .iter()
                .map(String::as_str)
                .collect();
            sui_id_store::federation_policy::FederationTrustPolicy::new(
                &provider.issuer,
                &provider.client_id,
                !provider.client_secret_env.is_empty(),
                &provider.scopes,
                &algs,
                &origins,
                provision_mode,
            )
            .map_err(|e| anyhow::anyhow!("federation_provider[{}]: {e}", provider.slug))?;
        }
        for user_source in &self.user_sources {
            user_source.validate_timeouts()?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
// lib.rs declares this module with #[path = "runtime/config.rs"], so a nested
// module resolves against runtime/, not runtime/config/; name the file.
#[path = "config/tests.rs"]
mod tests;

/// Configuration for one `[[user_sources]]` block (RFC 005).
///
/// Only `kind = "ldap"` is currently supported.  The config validator
/// rejects `url` values that use the cleartext `ldap://` scheme (P2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserSourceConfig {
    /// Discriminator: currently only `"ldap"` is accepted.
    pub kind: String,
    /// Human-readable slug used in audit log notes and error messages.
    pub slug: String,
    /// LDAP server URL.  Must be `ldaps://…` (TLS required, P2).
    pub url: String,
    /// DN of the read-only service account.
    pub bind_dn: String,
    /// Name of the environment variable holding the service-account password.
    /// The password is read from the environment at startup; it is never
    /// written to the config file or any log.
    pub bind_password_env: String,
    /// Base DN for the user search.
    pub user_search_base: String,
    /// LDAP filter with a single `{username}` placeholder (RFC 4515-escaped).
    pub user_search_filter: String,
    /// Attribute holding the stable unique identity (objectGUID, entryUUID, …).
    pub stable_id_attribute: String,
    /// Attribute to use as the display name (`cn`, `displayName`, …).
    #[serde(default)]
    pub display_name_attribute: Option<String>,
    /// Attribute to use as the email address (`mail`, `userPrincipalName`, …).
    #[serde(default)]
    pub email_attribute: Option<String>,
    /// Connect timeout in seconds (default 5).
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    /// Search / bind timeout in seconds (default 10).
    #[serde(default = "default_search_timeout")]
    pub search_timeout_secs: u64,
}

fn default_connect_timeout() -> u64 {
    5
}
fn default_search_timeout() -> u64 {
    10
}

impl UserSourceConfig {
    /// `connect_timeout_secs` and `search_timeout_secs` must each be at
    /// least 1: a `0` would make `ldap3`/`tokio::time::timeout` apply
    /// immediately, refusing every directory sign-in. Pure (no
    /// environment access), so `config check` and `serve` can both run
    /// it before anything else.
    fn validate_timeouts(&self) -> anyhow::Result<()> {
        if self.connect_timeout_secs == 0 {
            anyhow::bail!(
                "user_source[{}]: connect_timeout_secs must be at least 1",
                self.slug
            );
        }
        if self.search_timeout_secs == 0 {
            anyhow::bail!(
                "user_source[{}]: search_timeout_secs must be at least 1",
                self.slug
            );
        }
        Ok(())
    }

    /// Validate the config block, reading the bind password from the environment.
    /// Returns an error if `url` is not `ldaps://`, if `kind` is unknown, or if
    /// the environment variable is absent.
    pub fn validate_and_resolve_password(&self) -> anyhow::Result<String> {
        if self.kind != "ldap" {
            anyhow::bail!(
                "user_source: unknown kind {:?}; only \"ldap\" is supported",
                self.kind
            );
        }
        if !self.url.starts_with("ldaps://") {
            anyhow::bail!(
                "user_source[{}]: url must start with ldaps:// (P2 — TLS required); \
                 got {:?}",
                self.slug,
                self.url
            );
        }
        if self.bind_dn.is_empty() {
            anyhow::bail!(
                "user_source[{}]: bind_dn must not be empty (P2 — no anonymous bind)",
                self.slug
            );
        }
        self.validate_timeouts()?;
        let password = std::env::var(&self.bind_password_env).map_err(|_| {
            anyhow::anyhow!(
                "user_source[{}]: env var {:?} not set; the service-account \
                 password must be supplied via the environment, never inline",
                self.slug,
                self.bind_password_env
            )
        })?;
        Ok(password)
    }
}

/// Configuration for one `[[federation_providers]]` block (RFC 004).
///
/// The client secret is read from the environment variable named in
/// `client_secret_env` — never stored in the config file as plaintext.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationProviderConfig {
    /// URL-safe slug used in routes: `/auth/federated/{slug}/start`.
    pub slug: String,
    /// Human-readable label for the "Sign in with X" button.
    pub display_name: String,
    /// OIDC issuer URL (used to fetch `/.well-known/openid-configuration`).
    pub issuer: String,
    /// OAuth2 client id registered at the upstream.
    pub client_id: String,
    /// Name of the env var holding the client secret (never inline).
    /// Leave empty or omit for public clients (no secret).
    #[serde(default)]
    pub client_secret_env: String,
    /// Space-separated scopes to request. Default: `"openid email"`.
    #[serde(default = "default_fed_scopes")]
    pub scopes: String,
    /// `link_only` (default) or `provision_on_first_login`.
    #[serde(default = "default_provision_mode")]
    pub provision_mode: String,
    /// Whether the button is shown on the login screen.
    #[serde(default)]
    pub enabled: bool,
    /// Canonical HTTPS origins this provider's discovery document may name,
    /// e.g. `["https://accounts.google.com", "https://oauth2.googleapis.com"]`.
    /// Omitted or empty means the issuer's origin alone (RFC 134 D3).
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// RFC 096 Provider trust configuration: the ID-token signature algorithms
    /// this provider is trusted to use. Never learned from discovery — discovery
    /// may only narrow this set, never widen it.
    #[serde(default = "default_id_token_algs")]
    pub id_token_algs: Vec<String>,
}

fn default_fed_scopes() -> String {
    "openid email".into()
}
fn default_provision_mode() -> String {
    "link_only".into()
}
fn default_id_token_algs() -> Vec<String> {
    vec!["RS256".into()]
}

impl FederationProviderConfig {
    /// Resolve the client secret from the environment.
    /// Returns `None` for public clients (empty `client_secret_env`).
    pub fn resolve_secret(&self) -> anyhow::Result<Option<String>> {
        if self.client_secret_env.is_empty() {
            return Ok(None);
        }
        let secret = std::env::var(&self.client_secret_env).map_err(|_| {
            anyhow::anyhow!(
                "federation_provider[{}]: env var {:?} not set",
                self.slug,
                self.client_secret_env
            )
        })?;
        Ok(Some(secret))
    }
}
