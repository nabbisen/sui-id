-- RFC 155's option C (`0.100.0`): `server_settings.first_run_session_id`
-- is deleted.
--
-- Migration 0063 (RFC 156 D1) added this column so the setup wizard's
-- `/setup/lang` and `/setup/hibp` steps could verify their own first-run
-- exception inside a transaction. RFC 155's option C removed both steps,
-- and the first-run window they used, entirely: every console account
-- must hold a second factor to use the admin console, and the wizard's
-- administrator never has one yet, so no command a factor-less session
-- could run belongs in the wizard any more.
--
-- The column carries no `CHECK`, so this is a plain drop, same shape as
-- migration 0043.

ALTER TABLE server_settings DROP COLUMN first_run_session_id;
