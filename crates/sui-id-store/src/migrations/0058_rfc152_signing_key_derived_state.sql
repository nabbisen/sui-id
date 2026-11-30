-- RFC 152 D5 (Q7): which signing key signs, which are only published,
-- and which have retired is derived fresh from `created_at` and the
-- moment asked (`repos::signing_keys::choose_signer`/`derive_state`) —
-- never stored. `is_active` and `rotated_at` are dropped; the partial
-- unique index that enforced "at most one active key" goes with them,
-- since activity is no longer a column.
--
-- No FK references `signing_keys` from any other table, so this is a
-- plain rebuild: no `FK_DISABLE_REQUIRED` marker needed.

DROP INDEX idx_signing_keys_single_active;

CREATE TABLE _signing_keys_new (
    id               TEXT    PRIMARY KEY,
    algorithm        TEXT    NOT NULL,
    private_key_enc  BLOB    NOT NULL,
    public_key       BLOB    NOT NULL,
    created_at       TEXT    NOT NULL
);

INSERT INTO _signing_keys_new
SELECT id, algorithm, private_key_enc, public_key, created_at
FROM signing_keys;

DROP TABLE signing_keys;
ALTER TABLE _signing_keys_new RENAME TO signing_keys;
