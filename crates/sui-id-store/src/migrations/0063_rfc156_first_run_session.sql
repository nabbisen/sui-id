-- RFC 156 D1: the setup wizard's first-run exception (RFC 120 D5) needs a
-- durable marker so it can be verified inside a transaction rather than
-- trusted from the request alone. `first_run_session_id` names the one
-- session `/setup/admin` created; it is set once, by S12, immediately
-- after that session signs in, and cleared when the first-run breach-check
-- choice commits (S02's `FirstRun` authority) or when that session ends.
--
-- A plain `ALTER TABLE ADD COLUMN`, not a rebuild: the column carries no
-- `CHECK` referring to any other column, so SQLite's restriction (0051's
-- own comment) does not apply here.
--
-- `NULL` by default: an upgraded deployment's row has no first-run window,
-- so its setup steps redirect to the console from the first request.

ALTER TABLE server_settings ADD COLUMN first_run_session_id TEXT NULL;
