//! c6: rusqlite for SQLite, and SeaORM (asynchronous, over sqlx) for PostgreSQL, used here at its raw-SQL level.
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, DbBackend, DbErr, Statement, TransactionTrait};

pub async fn connect() -> DatabaseConnection {
    Database::connect(common::url()).await.expect("connect")
}

pub async fn setup(s: &str) -> DatabaseConnection {
    let c = connect().await;
    c.execute_unprepared(&common::setup_sql(s)).await.expect("setup");
    c
}

pub fn stmt(sql: String, values: Vec<sea_orm::Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Postgres, sql, values)
}

pub async fn append(c: &DatabaseConnection, s: &str, v: &str, locked: bool, foreign_await: bool) -> Result<(), DbErr> {
    let tx = c.begin().await?;
    let q = if locked { common::lock_head(s) } else { common::unlocked_head(s) };
    let row = tx.query_one_raw(stmt(q, vec![])).await?.expect("head row");
    let head: String = row.try_get("", "head")?;
    if foreign_await {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    tx.execute_raw(stmt(common::insert_effect(s), vec![v.to_string().into()])).await?;
    tx.execute_raw(stmt(common::insert_audit(s), vec![head.clone().into(), v.to_string().into()])).await?;
    if locked {
        tx.execute_raw(stmt(common::update_head(s), vec![head.clone().into(), v.to_string().into()])).await?;
    }
    tx.commit().await
}

pub async fn count_one(c: &DatabaseConnection, q: String, values: Vec<sea_orm::Value>) -> i64 {
    let row = c.query_one_raw(stmt(q, values)).await.expect("count").expect("row");
    row.try_get("", "n").expect("n")
}
