//! c9: rusqlite for SQLite, and diesel-async (over tokio-postgres) for PostgreSQL.
use diesel::QueryableByName;
use diesel::result::Error;
use diesel::sql_types::{BigInt, Text};
use diesel_async::scoped_futures::ScopedFutureExt;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};

#[derive(QueryableByName)]
pub struct Head {
    #[diesel(sql_type = Text)]
    pub head: String,
}

#[derive(QueryableByName)]
pub struct N {
    #[diesel(sql_type = BigInt)]
    pub n: i64,
}

pub async fn connect() -> AsyncPgConnection {
    AsyncPgConnection::establish(&common::url()).await.expect("connect")
}

pub async fn setup(s: &str) -> AsyncPgConnection {
    let mut c = connect().await;
    c.batch_execute(&common::setup_sql(s)).await.expect("setup");
    c
}

pub async fn append(c: &mut AsyncPgConnection, s: &str, v: &str, locked: bool, foreign_await: bool) -> Result<(), Error> {
    let s = s.to_string();
    let v = v.to_string();
    c.transaction::<_, Error, _>(|c| {
        async move {
            let q = if locked { common::lock_head(&s) } else { common::unlocked_head(&s) };
            let h: Head = diesel::sql_query(q).get_result(c).await?;
            if foreign_await {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            diesel::sql_query(common::insert_effect(&s)).bind::<Text, _>(v.clone()).execute(c).await?;
            diesel::sql_query(common::insert_audit(&s))
                .bind::<Text, _>(h.head.clone())
                .bind::<Text, _>(v.clone())
                .execute(c)
                .await?;
            if locked {
                diesel::sql_query(common::update_head(&s))
                    .bind::<Text, _>(h.head.clone())
                    .bind::<Text, _>(v.clone())
                    .execute(c)
                    .await?;
            }
            Ok(())
        }
        .scope_boxed()
    })
    .await
}

pub async fn count_one(c: &mut AsyncPgConnection, q: String) -> i64 {
    diesel::sql_query(q).get_result::<N>(c).await.expect("count").n
}
