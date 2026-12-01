use c3_tokio_postgres::*;

async fn concurrent(s: &str, locked: bool) -> (i64, i64) {
    let c = setup(s).await;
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
    let f: i64 = c.query_one(common::forks(s).as_str(), &[]).await.unwrap().get(0);
    let r: i64 = c.query_one(common::rows(s).as_str(), &[]).await.unwrap().get(0);
    (f, r)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row1_foreign_await_inside_a_transaction() {
    let mut c = setup("c3_r1").await;
    append(&mut c, "c3_r1", "x", true, true).await.unwrap();
    println!("A4RESULT c3 row1 body=async; a non-database await inside the open transaction compiles and runs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row2_locked_chain_never_forks() {
    let (f, r) = concurrent("c3_r2l", true).await;
    println!("A4RESULT c3 row2 locked forks={f} rows={r}");
    assert_eq!(f, 0);
    assert_eq!(r, (common::WORKERS * common::APPENDS) as i64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row2_mutation_unlocked_chain() {
    let (f, r) = concurrent("c3_r2u", false).await;
    println!("A4RESULT c3 row2-mutation unlocked forks={f} rows={r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row3_read_only_refuses_a_write() {
    let mut c = setup("c3_r3").await;
    let tx = c.build_transaction().read_only(true).start().await.unwrap();
    let e = tx.execute(common::insert_effect("c3_r3").as_str(), &[&"x"]).await.unwrap_err();
    let code = e.code().map(|c| c.code().to_string());
    println!("A4RESULT c3 row3 refused code={code:?}");
    assert_eq!(code.as_deref(), Some("25006"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row5_commit_failure_rolls_back() {
    let mut c = setup("c3_r5").await;
    let tx = c.transaction().await.unwrap();
    tx.execute(common::insert_effect("c3_r5").as_str(), &[&"r5"]).await.unwrap();
    tx.execute(common::insert_fail("c3_r5").as_str(), &[]).await.unwrap();
    let r = tx.commit().await;
    let n: i64 = c.query_one(common::effect_count("c3_r5").as_str(), &[&"r5"]).await.unwrap().get(0);
    println!("A4RESULT c3 row5 commit-error-surfaced={} effect-left={n}", r.is_err());
    assert!(r.is_err());
    assert_eq!(n, 0);
}
