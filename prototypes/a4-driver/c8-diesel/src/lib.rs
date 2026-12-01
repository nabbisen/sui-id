//! c8: rusqlite for SQLite, and Diesel (synchronous, over libpq) for PostgreSQL.
use diesel::connection::SimpleConnection;
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::result::Error;
use diesel::sql_types::{BigInt, Text};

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

pub fn connect() -> PgConnection {
    PgConnection::establish(&common::url()).expect("connect")
}

pub fn setup(s: &str) -> PgConnection {
    let mut c = connect();
    c.batch_execute(&common::setup_sql(s)).expect("setup");
    c
}

/// Today's shape (RFC 009 §2 row 1): the body is a synchronous closure over one transaction.
pub fn class_a<R>(
    c: &mut PgConnection,
    body: impl FnOnce(&mut PgConnection) -> Result<R, Error>,
) -> Result<R, Error> {
    c.transaction(body)
}

#[cfg(feature = "probe_await")]
pub fn probe(c: &mut PgConnection) {
    let _ = class_a(c, |_c| {
        std::future::ready(()).await;
        Ok(())
    });
}

pub fn append(c: &mut PgConnection, s: &str, v: &str, locked: bool) -> Result<(), Error> {
    class_a(c, |c| {
        let q = if locked { common::lock_head(s) } else { common::unlocked_head(s) };
        let h: Head = diesel::sql_query(q).get_result(c)?;
        diesel::sql_query(common::insert_effect(s)).bind::<Text, _>(v.to_string()).execute(c)?;
        diesel::sql_query(common::insert_audit(s))
            .bind::<Text, _>(h.head.clone())
            .bind::<Text, _>(v.to_string())
            .execute(c)?;
        if locked {
            diesel::sql_query(common::update_head(s))
                .bind::<Text, _>(h.head.clone())
                .bind::<Text, _>(v.to_string())
                .execute(c)?;
        }
        Ok(())
    })
}

pub fn count_one(c: &mut PgConnection, q: String) -> i64 {
    diesel::sql_query(q).get_result::<N>(c).expect("count").n
}
