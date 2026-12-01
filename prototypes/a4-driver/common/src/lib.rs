//! The SQL every candidate runs, so that only the driver differs.
//! Every table is schema-qualified, so pooled drivers need no search_path.

pub const WORKERS: usize = 8;
pub const APPENDS: usize = 40;

pub fn url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL")
}

/// A fresh schema: an effect table, an audit chain, its head, and a table whose insert makes COMMIT fail
/// (a deferred constraint trigger: the row-5 injection, independent of the driver).
pub fn setup_sql(s: &str) -> String {
    format!(
        r#"
DROP SCHEMA IF EXISTS {s} CASCADE;
CREATE SCHEMA {s};
CREATE TABLE {s}.effect (id BIGSERIAL PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE {s}.audit_log (seq BIGSERIAL PRIMARY KEY, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE {s}.chain_head (id INT PRIMARY KEY CHECK (id = 1), head TEXT NOT NULL);
INSERT INTO {s}.chain_head VALUES (1, '');
CREATE TABLE {s}.fail_commit (id INT PRIMARY KEY);
CREATE FUNCTION {s}.refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected commit failure'; END $$;
CREATE CONSTRAINT TRIGGER refuse_at_commit AFTER INSERT ON {s}.fail_commit
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {s}.refuse();
"#
    )
}

/// Row 2 as proposed: the chain head is a row, locked before it is read.
pub fn lock_head(s: &str) -> String {
    format!("SELECT head FROM {s}.chain_head WHERE id = 1 FOR UPDATE")
}
/// Row 2's mutation: today's SQLite read of the newest row, with no lock.
pub fn unlocked_head(s: &str) -> String {
    format!("SELECT COALESCE((SELECT hash FROM {s}.audit_log ORDER BY seq DESC LIMIT 1), '') AS head")
}
pub fn insert_effect(s: &str) -> String {
    format!("INSERT INTO {s}.effect (v) VALUES ($1::text)")
}
pub fn insert_audit(s: &str) -> String {
    format!("INSERT INTO {s}.audit_log (prev_hash, hash) VALUES ($1::text, md5($1::text || ':' || $2::text))")
}
pub fn update_head(s: &str) -> String {
    format!("UPDATE {s}.chain_head SET head = md5($1::text || ':' || $2::text) WHERE id = 1")
}
pub fn insert_fail(s: &str) -> String {
    format!("INSERT INTO {s}.fail_commit (id) VALUES (1)")
}
/// Two rows naming the same predecessor are a fork.
pub fn forks(s: &str) -> String {
    format!("SELECT (count(*) - count(DISTINCT prev_hash))::BIGINT AS n FROM {s}.audit_log")
}
pub fn rows(s: &str) -> String {
    format!("SELECT count(*)::BIGINT AS n FROM {s}.audit_log")
}
pub fn effect_count(s: &str) -> String {
    format!("SELECT count(*)::BIGINT AS n FROM {s}.effect WHERE v = $1::text")
}

/// The same guarantees in MariaDB/MySQL's dialect: `?` placeholders, `CONCAT` (`||` is OR there), a database as the
/// schema, and no deferred constraints (row 5 is injected another way, by ending the session before COMMIT).
pub mod my {
    pub fn url() -> String {
        std::env::var("MYSQL_URL").expect("MYSQL_URL")
    }
    /// One statement per element: no driver is asked to run several in one call.
    pub fn setup(s: &str) -> Vec<String> {
        vec![
            format!("DROP DATABASE IF EXISTS {s}"),
            format!("CREATE DATABASE {s}"),
            format!("CREATE TABLE {s}.effect (id BIGINT AUTO_INCREMENT PRIMARY KEY, v VARCHAR(255) NOT NULL) ENGINE=InnoDB"),
            format!(
                "CREATE TABLE {s}.audit_log (seq BIGINT AUTO_INCREMENT PRIMARY KEY, prev_hash VARCHAR(64) NOT NULL, \
                 hash VARCHAR(64) NOT NULL) ENGINE=InnoDB"
            ),
            format!("CREATE TABLE {s}.chain_head (id INT PRIMARY KEY CHECK (id = 1), head VARCHAR(64) NOT NULL) ENGINE=InnoDB"),
            format!("INSERT INTO {s}.chain_head VALUES (1, '')"),
        ]
    }
    pub fn lock_head(s: &str) -> String {
        format!("SELECT head FROM {s}.chain_head WHERE id = 1 FOR UPDATE")
    }
    pub fn unlocked_head(s: &str) -> String {
        format!("SELECT COALESCE((SELECT hash FROM {s}.audit_log ORDER BY seq DESC LIMIT 1), '') AS head")
    }
    pub fn insert_effect(s: &str) -> String {
        format!("INSERT INTO {s}.effect (v) VALUES (?)")
    }
    pub fn insert_audit(s: &str) -> String {
        format!("INSERT INTO {s}.audit_log (prev_hash, hash) VALUES (?, MD5(CONCAT(?, ':', ?)))")
    }
    pub fn update_head(s: &str) -> String {
        format!("UPDATE {s}.chain_head SET head = MD5(CONCAT(?, ':', ?)) WHERE id = 1")
    }
    pub fn forks(s: &str) -> String {
        format!("SELECT CAST(COUNT(*) - COUNT(DISTINCT prev_hash) AS SIGNED) AS n FROM {s}.audit_log")
    }
    pub fn rows(s: &str) -> String {
        format!("SELECT CAST(COUNT(*) AS SIGNED) AS n FROM {s}.audit_log")
    }
    pub fn effect_count(s: &str) -> String {
        format!("SELECT CAST(COUNT(*) AS SIGNED) AS n FROM {s}.effect WHERE v = ?")
    }
}
