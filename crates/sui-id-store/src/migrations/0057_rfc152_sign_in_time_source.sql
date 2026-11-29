-- RFC 152 D2 (Q6b): where a session's sign-in time came from, so that only
-- a credential sui-id itself checked, or a federated sign-in a provider
-- confirmed fresh on request, can satisfy a fresh-sign-in requirement.
--
-- No Rust step: both backfills are simple SQL, derived entirely from
-- columns already on the row -- nothing here is converted that a reader
-- of the audit log needs (unlike migration 0056's C27/T10).
--
-- § 1  sessions                  — authenticated_by, backfilled from
--                                   auth_methods. A `["fed"]`-only row never
--                                   had a credential checked, so its prior
--                                   time (Q6a's own backfill, to created_at)
--                                   is the accept-moment shape,
--                                   provider_unreported. Every other row —
--                                   password, directory, or federated with a
--                                   local second factor — had one.
-- § 2  federation_login_attempt  — fresh_requested_at, a new nullable
--                                   column with no backfill: no
--                                   pre-existing attempt row was ever asked
--                                   to be fresh, since Q6b is what adds that
--                                   concept.

-- ─── § 1: sessions ──────────────────────────────────────────────────────────

ALTER TABLE sessions ADD COLUMN authenticated_by TEXT
    CHECK (authenticated_by IN ('credential', 'provider_confirmed', 'provider_reported', 'provider_unreported'));

UPDATE sessions
SET authenticated_by = CASE
    WHEN auth_methods = '["fed"]' THEN 'provider_unreported'
    ELSE 'credential'
END;

-- ─── § 2: federation_login_attempt ──────────────────────────────────────────

ALTER TABLE federation_login_attempt ADD COLUMN fresh_requested_at TEXT;
