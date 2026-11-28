-- MIGRATION:FK_DISABLE_REQUIRED
-- RFC 152 D2/D9 (Q6a): a stored sign-in time, carried into every ID token,
-- and the end of the empty scope list's "permit any" meaning.
--
-- The Rust step that must run first (migration_0056_before_sql, called by
-- the runner before this SQL, inside the same transaction) has already:
--   * given every client whose allowed_scopes trimmed to empty an explicit
--     list (C27, one audit record per client);
--   * revoked every refresh token with revoked_at IS NULL and deleted every
--     row of auth_codes (T10, one audit record for both counts).
-- So by the time the SQL below runs, no clients row has an empty
-- allowed_scopes, auth_codes is empty, and every remaining refresh_tokens
-- row is either already revoked or was never active to begin with.
--
-- § 1  sessions        — authenticated_at, backfilled to created_at (D2:
--                        older than the truth, never newer).
-- § 2  auth_codes      — auth_time (NOT NULL: the table is empty here).
-- § 3  refresh_tokens  — auth_time (nullable: existing, now-revoked rows
--                        never get one; see tokens.rs's own read-side
--                        fail-closed guard for why that is safe).
-- § 4  clients         — allowed_scopes loses its DEFAULT '' and gains
--                        CHECK (trim(allowed_scopes, ' ' || char(9, 10, 13))
--                        <> ''), so the empty
--                        list's old meaning cannot return. Rebuilt from the
--                        live schema (migrated here through 0055), not
--                        from migration 0022's or 0002's own copy of it.

-- ─── § 1: sessions ──────────────────────────────────────────────────────────

ALTER TABLE sessions ADD COLUMN authenticated_at TEXT;
UPDATE sessions SET authenticated_at = created_at;

-- ─── § 2: auth_codes ────────────────────────────────────────────────────────

ALTER TABLE auth_codes ADD COLUMN auth_time TEXT NOT NULL;

-- ─── § 3: refresh_tokens ────────────────────────────────────────────────────

ALTER TABLE refresh_tokens ADD COLUMN auth_time TEXT;

-- ─── § 4: clients ───────────────────────────────────────────────────────────

CREATE TABLE _clients_new (
    id                          TEXT    PRIMARY KEY,
    name                        TEXT    NOT NULL,
    confidential                INTEGER NOT NULL
                                            CHECK (confidential IN (0, 1)),
    secret_hash                 TEXT,
    redirect_uris               TEXT    NOT NULL,
    is_disabled                 INTEGER NOT NULL DEFAULT 0
                                            CHECK (is_disabled  IN (0, 1)),
    is_deleted                  INTEGER NOT NULL DEFAULT 0
                                            CHECK (is_deleted   IN (0, 1)),
    -- DEFAULT '' is removed, and the CHECK below refuses an empty list:
    -- RFC 152 D9 ends "empty means permit any" for good.
    -- trim() strips only spaces unless told otherwise; tab, newline and
    -- carriage return are named so that none of them alone passes.
    allowed_scopes              TEXT    NOT NULL
                                            CHECK (trim(allowed_scopes, ' ' || char(9, 10, 13)) <> ''),
    post_logout_redirect_uris   TEXT    NOT NULL DEFAULT '[]',
    created_at                  TEXT    NOT NULL,
    updated_at                  TEXT    NOT NULL,
    consent_policy              TEXT    NOT NULL DEFAULT 'none',
    registered_via              TEXT    NOT NULL DEFAULT 'admin'
                                            CHECK (registered_via IN ('admin', 'dynamic')),
    logo_uri                    TEXT,
    homepage_uri                TEXT,
    privacy_policy_uri          TEXT,
    tos_uri                     TEXT,
    token_endpoint_auth_method  TEXT,
    grant_types                 TEXT,
    response_types              TEXT,
    -- Confidential clients must have a secret hash; public clients must not.
    CHECK (
        (confidential = 1 AND secret_hash IS NOT NULL) OR
        (confidential = 0 AND secret_hash IS NULL)
    )
);

INSERT INTO _clients_new
SELECT id, name, confidential, secret_hash, redirect_uris,
       is_disabled, is_deleted, allowed_scopes, post_logout_redirect_uris,
       created_at, updated_at, consent_policy, registered_via,
       logo_uri, homepage_uri, privacy_policy_uri, tos_uri,
       token_endpoint_auth_method, grant_types, response_types
FROM clients;

DROP TABLE clients;
ALTER TABLE _clients_new RENAME TO clients;
