//! c3: rusqlite for SQLite, and `tokio-postgres` (asynchronous) for PostgreSQL.
use tokio_postgres::{Client, Error, NoTls};

pub async fn connect() -> Client {
    let (client, conn) = tokio_postgres::connect(&common::url(), NoTls).await.expect("connect");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

pub async fn setup(s: &str) -> Client {
    let c = connect().await;
    c.batch_execute(&common::setup_sql(s)).await.expect("setup");
    c
}

/// `foreign_await`: the body waits on something that is not the database, while the transaction is open.
pub async fn append(c: &mut Client, s: &str, v: &str, locked: bool, foreign_await: bool) -> Result<(), Error> {
    let tx = c.transaction().await?;
    let q = if locked { common::lock_head(s) } else { common::unlocked_head(s) };
    let head: String = tx.query_one(q.as_str(), &[]).await?.get(0);
    if foreign_await {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    tx.execute(common::insert_effect(s).as_str(), &[&v]).await?;
    tx.execute(common::insert_audit(s).as_str(), &[&head, &v]).await?;
    if locked {
        tx.execute(common::update_head(s).as_str(), &[&head, &v]).await?;
    }
    tx.commit().await
}
