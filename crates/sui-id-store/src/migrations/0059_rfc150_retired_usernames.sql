-- RFC 150 R2: a username freed by a rename is retired, not freed
-- outright -- a federated or directory first sign-in must never be
-- given a name someone else used to hold (`repos::users::username_state`).
-- Starts empty: nothing retires a name until U40 (rename) runs.

CREATE TABLE retired_usernames (
    username TEXT PRIMARY KEY,
    last_holder_id TEXT NOT NULL REFERENCES users(id),
    retired_at TEXT NOT NULL
);
