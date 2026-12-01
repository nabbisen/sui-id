use c11_sqlx_mysql_facade::*;

fn concurrent(s: &str, locked: bool) -> (i64, i64) {
    let mut c = SyncConn::setup(s);
    let hs: Vec<_> = (0..common::WORKERS)
        .map(|w| {
            let s = s.to_string();
            std::thread::spawn(move || {
                let mut c = SyncConn::connect();
                for i in 0..common::APPENDS {
                    append(&mut c, &s, &format!("{w}-{i}"), locked).expect("append");
                }
            })
        })
        .collect();
    for h in hs {
        h.join().expect("join");
    }
    (c.query_i64(common::my::forks(s), vec![]).unwrap(), c.query_i64(common::my::rows(s), vec![]).unwrap())
}

#[test]
fn row1_body_is_a_synchronous_closure() {
    let mut c = SyncConn::setup("c11_r1");
    append(&mut c, "c11_r1", "x", true).unwrap();
    println!("A4RESULT c11 row1 body=synchronous-closure over an async driver (probe_await must fail to build)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row1_runs_on_tokio_blocking_threads() {
    let s = "c11_r1b";
    let mut c = tokio::task::spawn_blocking(move || SyncConn::setup(s)).await.unwrap();
    let mut hs = Vec::new();
    for w in 0..common::WORKERS {
        hs.push(tokio::task::spawn_blocking(move || {
            let mut c = SyncConn::connect();
            for i in 0..common::APPENDS {
                append(&mut c, s, &format!("{w}-{i}"), true).expect("append");
            }
        }));
    }
    for h in hs {
        h.await.expect("join");
    }
    let (f, r) = tokio::task::spawn_blocking(move || {
        (c.query_i64(common::my::forks(s), vec![]).unwrap(), c.query_i64(common::my::rows(s), vec![]).unwrap())
    })
    .await
    .unwrap();
    println!("A4RESULT c11 row1-blocking-pool spawn_blocking forks={f} rows={r}");
    assert_eq!(f, 0);
    assert_eq!(r, (common::WORKERS * common::APPENDS) as i64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn row1_direct_on_an_async_thread() {
    let r = std::panic::catch_unwind(|| {
        let _c = SyncConn::connect();
    });
    println!("A4RESULT c11 row1-async-thread direct-call panicked={}", r.is_err());
}

#[test]
fn row2_locked_chain_never_forks() {
    let (f, r) = concurrent("c11_r2l", true);
    println!("A4RESULT c11 row2 locked forks={f} rows={r}");
    assert_eq!(f, 0);
    assert_eq!(r, (common::WORKERS * common::APPENDS) as i64);
}

#[test]
fn row2_mutation_unlocked_chain() {
    let (f, r) = concurrent("c11_r2u", false);
    println!("A4RESULT c11 row2-mutation unlocked forks={f} rows={r}");
}

#[test]
fn row3_read_only_refuses_a_write() {
    let s = "c11_r3";
    let mut c = SyncConn::setup(s);
    c.exec("SET TRANSACTION READ ONLY".to_string(), vec![]).unwrap();
    let r = c.class_a(|tx| tx.exec(common::my::insert_effect(s), vec!["x".to_string()]));
    let msg = format!("{:?}", r);
    println!("A4RESULT c11 row3 refused={} detail={msg}", r.is_err());
    assert!(msg.to_lowercase().contains("read only"));
}

/// No deferred constraints here: the session is ended from outside after the writes and before COMMIT.
#[test]
fn row5_commit_failure_rolls_back() {
    let s = "c11_r5";
    let mut c = SyncConn::setup(s);
    let mut killer = SyncConn::connect();
    let r = c.class_a(|tx| {
        tx.exec(common::my::insert_effect(s), vec!["r5".to_string()])?;
        let id = tx.query_u64("SELECT CONNECTION_ID()".to_string())?;
        killer.exec(format!("KILL CONNECTION {id}"), vec![])?;
        Ok(())
    });
    let mut d = SyncConn::connect();
    let n = d.query_i64(common::my::effect_count(s), vec!["r5".to_string()]).unwrap();
    println!("A4RESULT c11 row5 commit-error-surfaced={} effect-left={n} detail={:?}", r.is_err(), r.as_ref().err().map(|e| e.to_string()));
    assert!(r.is_err());
    assert_eq!(n, 0);
}
