//! c2: rusqlite for SQLite, and sqlx (asynchronous) for PostgreSQL. No compile-time checked macros.
use sqlx::{AssertSqlSafe, Connection, Error, PgConnection, Row};

pub async fn connect() -> PgConnection {
    PgConnection::connect(&common::url()).await.expect("connect")
}

pub async fn setup(s: &str) -> PgConnection {
    let mut c = connect().await;
    sqlx::raw_sql(AssertSqlSafe(common::setup_sql(s))).execute(&mut c).await.expect("setup");
    c
}

pub async fn append(c: &mut PgConnection, s: &str, v: &str, locked: bool, foreign_await: bool) -> Result<(), Error> {
    let mut tx = c.begin().await?;
    let q = if locked { common::lock_head(s) } else { common::unlocked_head(s) };
    let head: String = sqlx::query(AssertSqlSafe(q)).fetch_one(&mut *tx).await?.try_get(0)?;
    if foreign_await {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    sqlx::query(AssertSqlSafe(common::insert_effect(s))).bind(v).execute(&mut *tx).await?;
    sqlx::query(AssertSqlSafe(common::insert_audit(s))).bind(&head).bind(v).execute(&mut *tx).await?;
    if locked {
        sqlx::query(AssertSqlSafe(common::update_head(s))).bind(&head).bind(v).execute(&mut *tx).await?;
    }
    tx.commit().await
}

pub async fn count_one(c: &mut PgConnection, q: String) -> i64 {
    sqlx::query(AssertSqlSafe(q)).fetch_one(c).await.expect("count").try_get(0).expect("n")
}
