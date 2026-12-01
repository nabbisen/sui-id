use c2_sqlx::*;
use sqlx::{AssertSqlSafe, Connection, Row};

async fn concurrent(s: &str, locked: bool) -> (i64, i64) {
    let mut c = setup(s).await;
    let mut hs = Vec::new();
    for w in 0..common::WORKERS {
        let s = s.to_string();
        hs.push(tokio::spawn(async move {
            let mut c = connect().await;
            for i in 0..common::APPENDS {
                append(&mut c, &s, &format!("{w}-{i}"), locked, false).await.expect("append");
            }
        }));
    }
    for h in hs {
        h.await.expect("join");
    }
    (count_one(&mut c, common::forks(s)).await, count_one(&mut c, common::rows(s)).await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row1_foreign_await_inside_a_transaction() {
    let mut c = setup("c2_r1").await;
    append(&mut c, "c2_r1", "x", true, true).await.unwrap();
    println!("A4RESULT c2 row1 body=async; a non-database await inside the open transaction compiles and runs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row2_locked_chain_never_forks() {
    let (f, r) = concurrent("c2_r2l", true).await;
    println!("A4RESULT c2 row2 locked forks={f} rows={r}");
    assert_eq!(f, 0);
    assert_eq!(r, (common::WORKERS * common::APPENDS) as i64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row2_mutation_unlocked_chain() {
    let (f, r) = concurrent("c2_r2u", false).await;
    println!("A4RESULT c2 row2-mutation unlocked forks={f} rows={r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row3_read_only_refuses_a_write() {
    let mut c = setup("c2_r3").await;
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET TRANSACTION READ ONLY").execute(&mut *tx).await.unwrap();
    let e = sqlx::query(AssertSqlSafe(common::insert_effect("c2_r3"))).bind("x").execute(&mut *tx).await.unwrap_err();
    let code = e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string());
    println!("A4RESULT c2 row3 refused code={code:?}");
    assert_eq!(code.as_deref(), Some("25006"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row5_commit_failure_rolls_back() {
    let mut c = setup("c2_r5").await;
    let mut tx = c.begin().await.unwrap();
    sqlx::query(AssertSqlSafe(common::insert_effect("c2_r5"))).bind("r5").execute(&mut *tx).await.unwrap();
    sqlx::query(AssertSqlSafe(common::insert_fail("c2_r5"))).execute(&mut *tx).await.unwrap();
    let r = tx.commit().await;
    let n: i64 = sqlx::query(AssertSqlSafe(common::effect_count("c2_r5")))
        .bind("r5")
        .fetch_one(&mut c)
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    println!("A4RESULT c2 row5 commit-error-surfaced={} effect-left={n}", r.is_err());
    assert!(r.is_err());
    assert_eq!(n, 0);
}
