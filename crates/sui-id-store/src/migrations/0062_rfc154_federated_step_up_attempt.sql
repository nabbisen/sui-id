-- RFC 154 stage 2 §3.2: a `federation_login_attempt` row can now serve a
-- step-up re-authentication, not only a sign-in. `purpose` distinguishes
-- the two; `step_up_session_id` and `step_up_user_id` name the session
-- and user a step-up attempt belongs to. The trailing CHECK makes the two
-- columns set exactly when `purpose = 'step_up'` (and, since a step-up
-- attempt always asks the provider for a fresh sign-in, `fresh_requested_
-- at` set too) -- a sign-in attempt can never carry a stray binding, and
-- a step-up attempt can never be missing one.
--
-- A table rebuild, not a plain `ALTER TABLE ADD COLUMN`: the CHECK spans
-- `purpose`, `step_up_session_id`, `step_up_user_id` and `fresh_requested_
-- at` together, and `purpose` is itself new in this migration -- SQLite's
-- own restriction (0051's own comment, same technique) is that a column
-- added by `ALTER TABLE ADD COLUMN` may not have a CHECK referring to any
-- other column of the table, including one added earlier in the same
-- migration. No table references `federation_login_attempt` by FOREIGN
-- KEY (0046's own comment), so no `MIGRATION:FK_DISABLE_REQUIRED` marker
-- is needed here, unlike 0051's.
--
-- `fresh_requested_at` is NOT constrained to `NULL` when `purpose =
-- 'sign_in'`: RFC 152 Q6b already sets it for a sign-in attempt whose
-- `next` carried an unexpired re-authentication marker (`federated_
-- start`'s own `fresh_requested` logic, unchanged by this migration).

CREATE TABLE _federation_login_attempt_new (
    id                             TEXT    PRIMARY KEY,
    provider_id                    TEXT    NOT NULL,
    provider_config_version        INTEGER NOT NULL
                                        CHECK (provider_config_version >= 0),
    provider_activation_generation INTEGER NOT NULL
                                        CHECK (provider_activation_generation >= 0),
    state_sha256            BLOB NOT NULL UNIQUE
                                 CHECK (length(state_sha256) = 32),
    nonce_sha256            BLOB NOT NULL
                                 CHECK (length(nonce_sha256) = 32),
    browser_binding_sha256  BLOB NOT NULL
                                 CHECK (length(browser_binding_sha256) = 32),
    pkce_verifier_sealed    BLOB NOT NULL,
    exact_redirect_uri      TEXT NOT NULL,
    next_path               TEXT,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending', 'exchanging', 'completed', 'failed')),
    claimed_at   TEXT,
    fresh_requested_at TEXT,

    -- RFC 154 stage 2 §3.2.
    purpose             TEXT NOT NULL DEFAULT 'sign_in'
                             CHECK (purpose IN ('sign_in', 'step_up')),
    step_up_session_id  TEXT,
    step_up_user_id     TEXT,

    CHECK (
        (status = 'pending' AND claimed_at IS NULL)
        OR (status != 'pending' AND claimed_at IS NOT NULL)
    ),
    CHECK (
        (purpose = 'step_up'
            AND step_up_session_id IS NOT NULL
            AND step_up_user_id IS NOT NULL
            AND fresh_requested_at IS NOT NULL)
        OR (purpose = 'sign_in'
            AND step_up_session_id IS NULL
            AND step_up_user_id IS NULL)
    )
) STRICT;

INSERT INTO _federation_login_attempt_new
SELECT id, provider_id, provider_config_version, provider_activation_generation,
       state_sha256, nonce_sha256, browser_binding_sha256, pkce_verifier_sealed,
       exact_redirect_uri, next_path, created_at, expires_at, status, claimed_at,
       fresh_requested_at, 'sign_in', NULL, NULL
FROM federation_login_attempt;

DROP TABLE federation_login_attempt;
ALTER TABLE _federation_login_attempt_new RENAME TO federation_login_attempt;

CREATE INDEX IF NOT EXISTS idx_federation_login_attempt_expires_at
    ON federation_login_attempt(expires_at);
