use c9_diesel_async::*;
use diesel::sql_types::Text;
use diesel_async::scoped_futures::ScopedFutureExt;
use diesel_async::{AsyncConnection, RunQueryDsl};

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
    let mut c = setup("c9_r1").await;
    append(&mut c, "c9_r1", "x", true, true).await.unwrap();
    println!("A4RESULT c9 row1 body=async closure; a non-database await inside the open transaction compiles and runs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row2_locked_chain_never_forks() {
    let (f, r) = concurrent("c9_r2l", true).await;
    println!("A4RESULT c9 row2 locked forks={f} rows={r}");
    assert_eq!(f, 0);
    assert_eq!(r, (common::WORKERS * common::APPENDS) as i64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row2_mutation_unlocked_chain() {
    let (f, r) = concurrent("c9_r2u", false).await;
    println!("A4RESULT c9 row2-mutation unlocked forks={f} rows={r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row3_read_only_refuses_a_write() {
    let mut c = setup("c9_r3").await;
    let r: Result<(), diesel::result::Error> = c
        .build_transaction()
        .read_only()
        .run(|c| {
            async move {
                diesel::sql_query(common::insert_effect("c9_r3"))
                    .bind::<Text, _>("x".to_string())
                    .execute(c)
                    .await
                    .map(|_| ())
            }
            .scope_boxed()
        })
        .await;
    let msg = format!("{:?}", r);
    println!("A4RESULT c9 row3 refused={} detail={msg}", r.is_err());
    assert!(msg.contains("read-only"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row5_commit_failure_rolls_back() {
    let mut c = setup("c9_r5").await;
    let r: Result<(), diesel::result::Error> = c
        .transaction(|c| {
            async move {
                diesel::sql_query(common::insert_effect("c9_r5")).bind::<Text, _>("r5".to_string()).execute(c).await?;
                diesel::sql_query(common::insert_fail("c9_r5")).execute(c).await?;
                Ok(())
            }
            .scope_boxed()
        })
        .await;
    let n = diesel::sql_query(common::effect_count("c9_r5"))
        .bind::<Text, _>("r5".to_string())
        .get_result::<N>(&mut c)
        .await
        .expect("count")
        .n;
    println!("A4RESULT c9 row5 commit-error-surfaced={} effect-left={n}", r.is_err());
    assert!(r.is_err());
    assert_eq!(n, 0);
}
