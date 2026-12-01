use c6_seaorm::*;
use sea_orm::{AccessMode, ConnectionTrait, TransactionTrait};

async fn concurrent(s: &str, locked: bool) -> (i64, i64) {
    let c = setup(s).await;
    let mut hs = Vec::new();
    for w in 0..common::WORKERS {
        let s = s.to_string();
        hs.push(tokio::spawn(async move {
            let c = connect().await;
            for i in 0..common::APPENDS {
                append(&c, &s, &format!("{w}-{i}"), locked, false).await.expect("append");
            }
        }));
    }
    for h in hs {
        h.await.expect("join");
    }
    (count_one(&c, common::forks(s), vec![]).await, count_one(&c, common::rows(s), vec![]).await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row1_foreign_await_inside_a_transaction() {
    let c = setup("c6_r1").await;
    append(&c, "c6_r1", "x", true, true).await.unwrap();
    println!("A4RESULT c6 row1 body=async; a non-database await inside the open transaction compiles and runs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row2_locked_chain_never_forks() {
    let (f, r) = concurrent("c6_r2l", true).await;
    println!("A4RESULT c6 row2 locked forks={f} rows={r}");
    assert_eq!(f, 0);
    assert_eq!(r, (common::WORKERS * common::APPENDS) as i64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row2_mutation_unlocked_chain() {
    let (f, r) = concurrent("c6_r2u", false).await;
    println!("A4RESULT c6 row2-mutation unlocked forks={f} rows={r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row3_read_only_refuses_a_write() {
    let c = setup("c6_r3").await;
    let tx = c.begin_with_config(None, Some(AccessMode::ReadOnly)).await.unwrap();
    let r = tx.execute_raw(stmt(common::insert_effect("c6_r3"), vec!["x".to_string().into()])).await;
    let msg = format!("{:?}", r);
    println!("A4RESULT c6 row3 refused={} detail={msg}", r.is_err());
    assert!(msg.contains("read-only"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row5_commit_failure_rolls_back() {
    let c = setup("c6_r5").await;
    let tx = c.begin().await.unwrap();
    tx.execute_raw(stmt(common::insert_effect("c6_r5"), vec!["r5".to_string().into()])).await.unwrap();
    tx.execute_raw(stmt(common::insert_fail("c6_r5"), vec![])).await.unwrap();
    let r = tx.commit().await;
    let n = count_one(&c, common::effect_count("c6_r5"), vec!["r5".to_string().into()]).await;
    println!("A4RESULT c6 row5 commit-error-surfaced={} effect-left={n}", r.is_err());
    assert!(r.is_err());
    assert_eq!(n, 0);
}
