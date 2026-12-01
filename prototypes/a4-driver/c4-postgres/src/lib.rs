//! c4: rusqlite for SQLite, and the synchronous `postgres` client for PostgreSQL.
use postgres::{Client, Error, NoTls, Transaction};

pub fn connect() -> Client {
    Client::connect(&common::url(), NoTls).expect("connect")
}

pub fn setup(s: &str) -> Client {
    let mut c = connect();
    c.batch_execute(&common::setup_sql(s)).expect("setup");
    c
}

/// Today's shape (RFC 009 §2 row 1): the body is a synchronous closure over one transaction.
pub fn class_a<R>(
    client: &mut Client,
    body: impl FnOnce(&mut Transaction<'_>) -> Result<R, Error>,
) -> Result<R, Error> {
    let mut tx = client.transaction()?;
    let r = body(&mut tx)?;
    tx.commit()?;
    Ok(r)
}

#[cfg(feature = "probe_await")]
pub fn probe(client: &mut Client) {
    let _ = class_a(client, |_tx| {
        std::future::ready(()).await;
        Ok(())
    });
}

pub fn append(client: &mut Client, s: &str, v: &str, locked: bool) -> Result<(), Error> {
    class_a(client, |tx| {
        let q = if locked { common::lock_head(s) } else { common::unlocked_head(s) };
        let head: String = tx.query_one(q.as_str(), &[])?.get(0);
        tx.execute(common::insert_effect(s).as_str(), &[&v])?;
        tx.execute(common::insert_audit(s).as_str(), &[&head, &v])?;
        if locked {
            tx.execute(common::update_head(s).as_str(), &[&head, &v])?;
        }
        Ok(())
    })
}
