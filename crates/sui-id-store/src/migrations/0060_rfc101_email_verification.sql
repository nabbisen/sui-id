-- Migration 0060: email verification (RFC 101 R3).
--
-- § 1. users.email_verified_address — the normalized address that was
--      verified, distinct from users.email_normalized (the address
--      currently on the account, which may have changed since). A
--      CHECK ties it to email_verified_at: one is NULL exactly when
--      the other is. Measured directly (see this migration's own
--      test): SQLite enforces a cross-column CHECK added via
--      ALTER TABLE ADD COLUMN, so no trigger pair is needed.
--
--      No backfill: measured before this stage (R3's dispatch, §2),
--      nothing anywhere ever writes email_verified_at, so every
--      existing row already has it NULL.
--
-- § 2. email_verification_tokens — password_reset_tokens' own shape
--      (RFC 101 D6): single-use, hashed at rest, expiring, revocable.
--      A separate table rather than a new password_reset_tokens.
--      issued_via value (RFC 101 §3.1 of R3's dispatch): one shared
--      table would let a verification token reach /reset-password's
--      lookup, a password reset by a token that was never meant for
--      one. Two tables make that impossible by construction.
--
--      address_normalized records the address the link was sent to,
--      so U42 can refuse a link whose address has since changed
--      (R3's dispatch §3.4 step 4) without re-deriving it from
--      anything that could have moved.

ALTER TABLE users ADD COLUMN email_verified_address TEXT
    CHECK ((email_verified_address IS NULL) = (email_verified_at IS NULL));

CREATE TABLE email_verification_tokens (
    id                 TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash         BLOB NOT NULL,
    address_normalized TEXT NOT NULL,
    issued_at          TEXT NOT NULL,
    expires_at         TEXT NOT NULL,
    consumed_at        TEXT,
    revoked_at         TEXT,
    requester_ip       TEXT
) STRICT;

CREATE UNIQUE INDEX idx_email_verification_tokens_token_hash
    ON email_verification_tokens (token_hash);

CREATE INDEX idx_email_verification_tokens_expires_at
    ON email_verification_tokens (expires_at);
