//! c10: MariaDB/MySQL through the synchronous `mysql` crate.
use mysql::prelude::*;
use mysql::{Conn, Error, Opts, Transaction, TxOpts};

pub fn connect() -> Conn {
    Conn::new(Opts::from_url(&common::my::url()).expect("url")).expect("connect")
}

pub fn setup(s: &str) -> Conn {
    let mut c = connect();
    for q in common::my::setup(s) {
        c.query_drop(q).expect("setup");
    }
    c
}

/// Today's shape (RFC 009 §2 row 1): the body is a synchronous closure over one transaction.
pub fn class_a<R>(c: &mut Conn, body: impl FnOnce(&mut Transaction<'_>) -> Result<R, Error>) -> Result<R, Error> {
    let mut tx = c.start_transaction(TxOpts::default())?;
    let r = body(&mut tx)?;
    tx.commit()?;
    Ok(r)
}

#[cfg(feature = "probe_await")]
pub fn probe(c: &mut Conn) {
    let _ = class_a(c, |_tx| {
        std::future::ready(()).await;
        Ok(())
    });
}

pub fn append(c: &mut Conn, s: &str, v: &str, locked: bool) -> Result<(), Error> {
    class_a(c, |tx| {
        let q = if locked { common::my::lock_head(s) } else { common::my::unlocked_head(s) };
        let head: String = tx.query_first(q)?.expect("head");
        tx.exec_drop(common::my::insert_effect(s), (v.to_string(),))?;
        tx.exec_drop(common::my::insert_audit(s), (head.clone(), head.clone(), v.to_string()))?;
        if locked {
            tx.exec_drop(common::my::update_head(s), (head.clone(), v.to_string()))?;
        }
        Ok(())
    })
}

pub fn count(c: &mut Conn, q: String) -> i64 {
    c.query_first::<i64, _>(q).expect("count").expect("row")
}
