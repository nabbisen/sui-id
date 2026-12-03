-- Migration 0061: email change (RFC 101 series 2, R4/R5).
--
-- A separate table from email_verification_tokens and
-- password_reset_tokens, for R3's own reason repeated here: a
-- verification token must never change an address, and a change token
-- must never verify the current one. Each table makes the other's
-- capability impossible by construction, not merely unused.
--
-- new_address / new_address_normalized: the target address, as typed
-- and normalized, so U44 (confirm) never has to re-derive the
-- normalized form from anything that could have moved.
-- previous_address: the address on the account when the change was
-- asked for, NULL when there was none -- read by the two notices to
-- the old address (dispatch §3.3/§3.4), so they still name the right
-- mailbox even if the account's address is written again before a
-- notice is sent.
-- initiated_by: NULL for the person's own request, else the
-- administrator's user id (RFC 101 §6.3, RFC 150 §3).
-- cancelled_at: distinct from consumed_at -- a row can be cancelled
-- (superseded by a later request, or cancelled outright) without ever
-- being confirmed, and the two must never both be set.

CREATE TABLE email_change_requests (
    id                     TEXT PRIMARY KEY,
    user_id                TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    new_address            TEXT NOT NULL,
    new_address_normalized TEXT NOT NULL,
    previous_address       TEXT,
    token_hash             BLOB NOT NULL,
    initiated_by           TEXT,
    issued_at              TEXT NOT NULL,
    expires_at             TEXT NOT NULL,
    consumed_at            TEXT,
    cancelled_at           TEXT,
    requester_ip           TEXT,
    CHECK (consumed_at IS NULL OR cancelled_at IS NULL)
) STRICT;

CREATE UNIQUE INDEX idx_email_change_requests_token_hash
    ON email_change_requests (token_hash);

CREATE INDEX idx_email_change_requests_expires_at
    ON email_change_requests (expires_at);

-- "At most one live request per user" (dispatch §3.1) is enforced by
-- the command, not this index: a partial unique index on "live" rows
-- would need consumed_at/cancelled_at both IS NULL in its predicate,
-- which SQLite allows, but U11 already cancels the user's earlier
-- live request inside the same transaction before inserting the new
-- one (D6's "invalidated when a competing change is initiated"), so a
-- second live row for the same user is never actually written. Kept
-- as a plain index, matching email_verification_tokens' own choice not
-- to duplicate a command-level invariant in the schema.
CREATE INDEX idx_email_change_requests_user_id
    ON email_change_requests (user_id);
