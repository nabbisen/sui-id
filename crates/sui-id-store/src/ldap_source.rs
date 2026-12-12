//! LDAP user-source implementation (RFC 005, `ldap` feature).
//!
//! Implements `UserSource` for an LDAP directory using the `ldap3` crate.
//! The implementation follows the **search-then-bind** pattern: the service
//! account binds first, searches for the user's DN by username, then binds
//! a second time with the user's own credentials to verify the password.
//! An empty search result and a wrong-password bind failure are both returned
//! as `Ok(None)` — indistinguishable to callers (P3).
//!
//! # Security invariants enforced here
//!
//! - **P1 (no DN injection):** the username is escaped per RFC 4515 before
//!   being substituted into `user_search_filter`.
//! - **P2 (TLS required):** the config loader rejects `ldap://` URLs; only
//!   `ldaps://` is accepted at this layer.
//! - **P3 (timing equivalence):** both the "unknown user" and "wrong password"
//!   paths execute a search (the latter also a user bind) and return the same
//!   `Ok(None)` — no short-circuit on a search miss.
//! - **P6 (least-privilege):** the service account (`bind_dn`) is used only
//!   to search; it never writes.

#![cfg(feature = "ldap")]

use crate::user_source::{ExternalUserRecord, UserSource, UserSourceError};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};

// ── LDAP configuration ────────────────────────────────────────────────────────

/// Configuration for one `[[user_sources]]` block of kind `ldap`.
#[derive(Debug, Clone)]
pub struct LdapUserSourceConfig {
    /// Human-readable slug (matches the config block key).
    pub slug: String,
    /// LDAP URL.  **Must** use `ldaps://` — cleartext `ldap://` is rejected
    /// at config-load time by the binary crate.
    pub url: String,
    /// DN of the service account used to search the directory.
    pub bind_dn: String,
    /// Password for the service account.  Loaded from an environment variable
    /// at config-load time; never written to disk.
    pub bind_password: String,
    /// Base DN for the user search (e.g. `"ou=people,dc=example,dc=com"`).
    pub user_search_base: String,
    /// LDAP filter template.  Must contain exactly one `{username}` placeholder
    /// which is substituted with the RFC-4515-escaped username.
    /// Example: `"(uid={username})"`.
    pub user_search_filter: String,
    /// Attribute holding the stable identity (never reused for another person).
    /// Examples: `"objectGUID"` (AD), `"entryUUID"` (OpenLDAP), `"dn"`.
    pub stable_id_attribute: String,
    /// Attribute to use as the display name.  Optional; falls back to
    /// `display_username` if absent.
    pub display_name_attribute: Option<String>,
    /// Attribute to use as the email address.  Optional.
    pub email_attribute: Option<String>,
    /// Connect + STARTTLS timeout in seconds (default 5).
    pub connect_timeout_secs: u64,
    /// Search + bind timeout in seconds (default 10).
    pub search_timeout_secs: u64,
}

// ── LDAP user source ──────────────────────────────────────────────────────────

pub struct LdapUserSource {
    cfg: LdapUserSourceConfig,
}

impl LdapUserSource {
    pub fn new(cfg: LdapUserSourceConfig) -> Self {
        Self { cfg }
    }

    /// Connect to the LDAP server and return a ready connection.
    async fn connect(&self) -> Result<Ldap, UserSourceError> {
        let settings = LdapConnSettings::new().set_conn_timeout(std::time::Duration::from_secs(
            self.cfg.connect_timeout_secs,
        ));
        let (conn, ldap) = LdapConnAsync::with_settings(settings, &self.cfg.url)
            .await
            .map_err(|e| UserSourceError::Transport(e.to_string()))?;
        // Drive the connection in a background task.
        ldap3::drive!(conn);
        Ok(ldap)
    }

    /// Bind as the service account.
    async fn service_bind(&self, ldap: &mut Ldap) -> Result<(), UserSourceError> {
        let result = self
            .with_search_timeout(ldap)
            .simple_bind(&self.cfg.bind_dn, &self.cfg.bind_password)
            .await
            .map_err(|e| UserSourceError::Transport(e.to_string()))?;
        result
            .success()
            .map_err(|e| UserSourceError::ServiceBind(e.to_string()))?;
        Ok(())
    }

    /// Apply `search_timeout_secs` to the next bind on `ldap` (a bind has
    /// exactly one reply, so `ldap3`'s per-reply `with_timeout` already
    /// bounds the whole operation). A search goes through `first_entry`'s
    /// own `tokio::time::timeout` instead -- see its doc comment.
    fn with_search_timeout<'a>(&self, ldap: &'a mut Ldap) -> &'a mut Ldap {
        ldap.with_timeout(std::time::Duration::from_secs(self.cfg.search_timeout_secs))
    }
}

impl LdapUserSource {
    /// Refuse a cleartext URL (P2), as defence in depth behind the config
    /// validator.
    fn require_ldaps(&self) -> Result<(), UserSourceError> {
        if self.cfg.url.starts_with("ldap://") && !self.cfg.url.starts_with("ldaps://") {
            return Err(UserSourceError::Config(
                "cleartext ldap:// is not permitted; use ldaps://".into(),
            ));
        }
        Ok(())
    }

    /// Attributes fetched for a user entry.
    fn attributes(&self) -> Vec<&str> {
        let mut attrs: Vec<&str> = vec!["dn", &self.cfg.stable_id_attribute];
        if let Some(ref dn_attr) = self.cfg.display_name_attribute {
            attrs.push(dn_attr);
        }
        if let Some(ref em_attr) = self.cfg.email_attribute {
            attrs.push(em_attr);
        }
        attrs
    }

    /// Run one search and return its first entry, if any.
    ///
    /// `ldap3`'s `with_timeout` (used for every bind) resets with each
    /// reply a search receives, so it bounds the gap between replies, not
    /// the search as a whole -- a directory that keeps sending entries,
    /// never finishing, would never trip it. The whole call is wrapped in
    /// `tokio::time::timeout` instead, so `search_timeout_secs` is a bound
    /// on the entire search.
    async fn first_entry(
        &self,
        ldap: &mut Ldap,
        base: &str,
        scope: Scope,
        filter: &str,
    ) -> Result<Option<SearchEntry>, UserSourceError> {
        let attrs = self.attributes();
        let limit = std::time::Duration::from_secs(self.cfg.search_timeout_secs);
        let result =
            tokio::time::timeout(limit, ldap.search(base, scope, filter, attrs.as_slice()))
                .await
                .map_err(|_| UserSourceError::Transport("search timed out".into()))?
                .map_err(|e| UserSourceError::Transport(e.to_string()))?;
        // A base-object search on a DN that does not exist is rc 32
        // (noSuchObject): an ordinary miss, not a transport failure.
        if result.1.rc == 32 {
            return Ok(None);
        }
        let (entries, _res) = result
            .success()
            .map_err(|e| UserSourceError::Transport(e.to_string()))?;
        Ok(entries.into_iter().next().map(SearchEntry::construct))
    }

    /// Build the record for an authenticated entry.
    fn record(&self, entry: &SearchEntry, display_username: String) -> ExternalUserRecord {
        let stable_id = entry
            .attrs
            .get(&self.cfg.stable_id_attribute)
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_else(|| entry.dn.clone()); // fall back to DN
        let display_name = self
            .cfg
            .display_name_attribute
            .as_deref()
            .and_then(|a| entry.attrs.get(a)?.first().cloned());
        let email = self
            .cfg
            .email_attribute
            .as_deref()
            .and_then(|a| entry.attrs.get(a)?.first().cloned());
        ExternalUserRecord {
            stable_id,
            display_username,
            email,
            display_name,
            source_slug: self.cfg.slug.clone(),
        }
    }

    /// Bind as `dn` with `password`; `true` only for a successful bind.
    ///
    /// Refuses, sending nothing, when [`is_unauthenticated_bind`] says the
    /// password is empty: an LDAP simple bind with a name and an empty
    /// password is defined as an *unauthenticated* bind (RFC 4513 §5.1.2),
    /// which many directories answer with success without checking
    /// anything -- this is the second, independent place that refusal is
    /// made (the sign-in handlers in the `sui-id` crate make the first;
    /// neither depends on the other running).
    async fn user_bind(
        &self,
        ldap: &mut Ldap,
        dn: &str,
        password: &str,
    ) -> Result<bool, UserSourceError> {
        if is_unauthenticated_bind(password) {
            return Ok(false);
        }
        let bind_result = self
            .with_search_timeout(ldap)
            .simple_bind(dn, password)
            .await
            .map_err(|e| UserSourceError::Transport(e.to_string()))?;
        // rc=49 is "invalid credentials"; any non-zero is treated as
        // authentication failure (P3 — no rc distinction exposed to caller).
        Ok(bind_result.rc == 0)
    }
}

/// `true` when `password` would make `simple_bind` an LDAP *unauthenticated*
/// bind (RFC 4513 §5.1.2: a non-empty name with an empty password) rather
/// than an authentication attempt. Split out from [`LdapUserSource::
/// user_bind`] so this rule has a test that needs no live connection.
fn is_unauthenticated_bind(password: &str) -> bool {
    password.is_empty()
}

impl LdapUserSource {
    /// The body of `authenticate`, over a connection the caller already
    /// has. Split out so a test can hand it a plain connection to a local
    /// stand-in, without `require_ldaps`/`connect`'s TLS requirement in
    /// the way.
    async fn authenticate_on(
        &self,
        mut ldap: Ldap,
        username: &str,
        password: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        self.service_bind(&mut ldap).await?;

        // Build the search filter with RFC 4515 escaping of the username (P1).
        let escaped = escape_filter_value(username);
        let filter = self.cfg.user_search_filter.replace("{username}", &escaped);

        // P3: even on a search miss, we proceed to a decoy bind (and
        // return Ok(None)) -- the same shape `authenticate_stable_id`
        // uses, so an unknown username costs the same as a known one
        // with the wrong password.
        let Some(entry) = self
            .first_entry(
                &mut ldap,
                &self.cfg.user_search_base,
                Scope::Subtree,
                &filter,
            )
            .await?
        else {
            let decoy = format!("cn=sui-id-no-such-entry,{}", self.cfg.user_search_base);
            let _ = self.user_bind(&mut ldap, &decoy, password).await?;
            return Ok(None);
        };

        // P3: attempt the user bind to verify the password. A bind failure
        // is indistinguishable from a search miss — both return Ok(None).
        if !self.user_bind(&mut ldap, &entry.dn, password).await? {
            return Ok(None);
        }
        let _ = ldap.unbind().await;
        Ok(Some(self.record(&entry, username.to_owned())))
    }

    /// The body of `authenticate_stable_id`, over a connection the caller
    /// already has. Split out for the same reason as `authenticate_on`.
    ///
    /// Searches by stable id **and** the configured user filter (with
    /// `{username}` as `*`), so the directory's own restrictions still
    /// apply (ruling 2); a stored DN is searched as a base object, only
    /// under `user_search_base` (ruling 3). A miss and a wrong password
    /// both run a search and a bind attempt, and both are `Ok(None)`
    /// (ruling 4).
    async fn authenticate_stable_id_on(
        &self,
        mut ldap: Ldap,
        stable_id: &str,
        password: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        self.service_bind(&mut ldap).await?;
        let base = self.cfg.user_search_base.as_str();

        let by_attribute = if self.cfg.stable_id_attribute.eq_ignore_ascii_case("dn") {
            None
        } else {
            let filter = crate::ldap_filter::stable_id_filter(
                &self.cfg.stable_id_attribute,
                stable_id,
                &self.cfg.user_search_filter,
            );
            self.first_entry(&mut ldap, base, Scope::Subtree, &filter)
                .await?
        };
        let entry = match by_attribute {
            Some(entry) => Some(entry),
            // The stored id is a DN when the attribute was missing or binary
            // at provisioning: search it as a base object, under the base.
            None if crate::ldap_filter::dn_is_under_base(stable_id, base) => {
                let filter = crate::ldap_filter::any_user_filter(&self.cfg.user_search_filter);
                self.first_entry(&mut ldap, stable_id, Scope::Base, &filter)
                    .await?
            }
            None => {
                if self.cfg.stable_id_attribute.eq_ignore_ascii_case("dn") {
                    // P3: no search ran for an id outside the base; run one.
                    let filter = crate::ldap_filter::any_user_filter(&self.cfg.user_search_filter);
                    let _ = self
                        .first_entry(&mut ldap, base, Scope::Base, &filter)
                        .await?;
                }
                None
            }
        };

        let Some(entry) = entry else {
            // P3: a bind attempt on the miss path too, against a name that
            // does not exist; its result is ignored.
            let decoy = format!("cn=sui-id-no-such-entry,{base}");
            let _ = self.user_bind(&mut ldap, &decoy, password).await?;
            return Ok(None);
        };
        if !self.user_bind(&mut ldap, &entry.dn, password).await? {
            return Ok(None);
        }
        let _ = ldap.unbind().await;
        let mut record = self.record(&entry, entry.dn.clone());
        // Found by the stored id: report that id, so a DN that differs from
        // the stored one only in case or spacing still matches the shadow.
        if record.stable_id == stable_id
            || crate::ldap_filter::same_dn(&record.stable_id, stable_id)
        {
            record.stable_id = stable_id.to_owned();
        }
        Ok(Some(record))
    }
}

#[async_trait::async_trait]
impl UserSource for LdapUserSource {
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        self.require_ldaps()?;
        let ldap = self.connect().await?;
        self.authenticate_on(ldap, username, password).await
    }

    async fn authenticate_stable_id(
        &self,
        stable_id: &str,
        password: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        self.require_ldaps()?;
        let ldap = self.connect().await?;
        self.authenticate_stable_id_on(ldap, stable_id, password)
            .await
    }

    fn slug(&self) -> &str {
        &self.cfg.slug
    }
}

// ── RFC 4515 filter-value escaping (P1) ──────────────────────────────────────

/// The single substitution point for `{username}` in `user_search_filter`;
/// defined with the other pure filter helpers in [`crate::ldap_filter`].
pub use crate::ldap_filter::escape_filter_value;

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
