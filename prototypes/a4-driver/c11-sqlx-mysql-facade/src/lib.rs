//! c11: MariaDB/MySQL through sqlx's ASYNCHRONOUS driver, behind a SYNCHRONOUS facade written here: one current-thread
//! runtime per connection, each statement driven to completion with `block_on`. The transaction body is a synchronous
//! closure, as in c10. This is the pattern for an engine whose only Rust driver is asynchronous.
use sqlx::{AssertSqlSafe, Connection, Error, MySql, MySqlConnection, Row, Transaction};
use tokio::runtime::{Builder, Runtime};

pub struct SyncConn {
    rt: Runtime,
    conn: MySqlConnection,
}

pub struct SyncTx<'a, 'c> {
    rt: &'a Runtime,
    tx: &'a mut Transaction<'c, MySql>,
}

fn query(sql: String, binds: Vec<String>) -> sqlx::query::Query<'static, MySql, sqlx::mysql::MySqlArguments> {
    let mut q = sqlx::query(AssertSqlSafe(sql));
    for b in binds {
        q = q.bind(b);
    }
    q
}

impl SyncConn {
    pub fn connect() -> Self {
        let rt = Builder::new_current_thread().enable_all().build().expect("runtime");
        let conn = rt.block_on(MySqlConnection::connect(&common::my::url())).expect("connect");
        Self { rt, conn }
    }

    pub fn setup(s: &str) -> Self {
        let mut c = Self::connect();
        for q in common::my::setup(s) {
            c.exec(q, vec![]).expect("setup");
        }
        c
    }

    pub fn exec(&mut self, sql: String, binds: Vec<String>) -> Result<u64, Error> {
        self.rt.block_on(query(sql, binds).execute(&mut self.conn)).map(|r| r.rows_affected())
    }

    pub fn query_i64(&mut self, sql: String, binds: Vec<String>) -> Result<i64, Error> {
        self.rt.block_on(query(sql, binds).fetch_one(&mut self.conn))?.try_get::<i64, _>(0)
    }

    /// Today's shape (RFC 009 §2 row 1): the body is a synchronous closure over one transaction.
    pub fn class_a<R>(&mut self, body: impl FnOnce(&mut SyncTx<'_, '_>) -> Result<R, Error>) -> Result<R, Error> {
        let SyncConn { rt, conn } = self;
        let mut tx = rt.block_on(conn.begin())?;
        let r = {
            let mut h = SyncTx { rt: &*rt, tx: &mut tx };
            body(&mut h)
        };
        match r {
            Ok(v) => {
                rt.block_on(tx.commit())?;
                Ok(v)
            }
            Err(e) => {
                let _ = rt.block_on(tx.rollback());
                Err(e)
            }
        }
    }
}

impl SyncTx<'_, '_> {
    pub fn exec(&mut self, sql: String, binds: Vec<String>) -> Result<u64, Error> {
        self.rt.block_on(query(sql, binds).execute(&mut **self.tx)).map(|r| r.rows_affected())
    }
    pub fn query_string(&mut self, sql: String) -> Result<String, Error> {
        self.rt.block_on(query(sql, vec![]).fetch_one(&mut **self.tx))?.try_get::<String, _>(0)
    }
    pub fn query_u64(&mut self, sql: String) -> Result<u64, Error> {
        self.rt.block_on(query(sql, vec![]).fetch_one(&mut **self.tx))?.try_get::<u64, _>(0)
    }
}

#[cfg(feature = "probe_await")]
pub fn probe(c: &mut SyncConn) {
    let _ = c.class_a(|_tx| {
        std::future::ready(()).await;
        Ok(())
    });
}

pub fn append(c: &mut SyncConn, s: &str, v: &str, locked: bool) -> Result<(), Error> {
    c.class_a(|tx| {
        let q = if locked { common::my::lock_head(s) } else { common::my::unlocked_head(s) };
        let head = tx.query_string(q)?;
        tx.exec(common::my::insert_effect(s), vec![v.to_string()])?;
        tx.exec(common::my::insert_audit(s), vec![head.clone(), head.clone(), v.to_string()])?;
        if locked {
            tx.exec(common::my::update_head(s), vec![head.clone(), v.to_string()])?;
        }
        Ok(())
    })
}
