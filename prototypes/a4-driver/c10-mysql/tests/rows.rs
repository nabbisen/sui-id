use c10_mysql::*;
use mysql::prelude::*;
use mysql::{AccessMode, TxOpts};

fn concurrent(s: &str, locked: bool) -> (i64, i64) {
    let mut c = setup(s);
    let hs: Vec<_> = (0..common::WORKERS)
        .map(|w| {
            let s = s.to_string();
            std::thread::spawn(move || {
                let mut c = connect();
                for i in 0..common::APPENDS {
                    append(&mut c, &s, &format!("{w}-{i}"), locked).expect("append");
                }
            })
        })
        .collect();
    for h in hs {
        h.join().expect("join");
    }
    (count(&mut c, common::my::forks(s)), count(&mut c, common::my::rows(s)))
}

#[test]
fn row1_body_is_a_synchronous_closure() {
    let mut c = setup("c10_r1");
    append(&mut c, "c10_r1", "x", true).unwrap();
    println!("A4RESULT c10 row1 body=synchronous-closure (probe_await must fail to build)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row1_runs_on_tokio_blocking_threads() {
    let s = "c10_r1b";
    let mut c = tokio::task::spawn_blocking(move || setup(s)).await.unwrap();
    let mut hs = Vec::new();
    for w in 0..common::WORKERS {
        hs.push(tokio::task::spawn_blocking(move || {
            let mut c = connect();
            for i in 0..common::APPENDS {
                append(&mut c, s, &format!("{w}-{i}"), true).expect("append");
            }
        }));
    }
    for h in hs {
        h.await.expect("join");
    }
    let (f, r) = tokio::task::spawn_blocking(move || (count(&mut c, common::my::forks(s)), count(&mut c, common::my::rows(s))))
        .await
        .unwrap();
    println!("A4RESULT c10 row1-blocking-pool spawn_blocking forks={f} rows={r}");
    assert_eq!(f, 0);
    assert_eq!(r, (common::WORKERS * common::APPENDS) as i64);
}

#[test]
fn row2_locked_chain_never_forks() {
    let (f, r) = concurrent("c10_r2l", true);
    println!("A4RESULT c10 row2 locked forks={f} rows={r}");
    assert_eq!(f, 0);
    assert_eq!(r, (common::WORKERS * common::APPENDS) as i64);
}

#[test]
fn row2_mutation_unlocked_chain() {
    let (f, r) = concurrent("c10_r2u", false);
    println!("A4RESULT c10 row2-mutation unlocked forks={f} rows={r}");
}

#[test]
fn row3_read_only_refuses_a_write() {
    let mut c = setup("c10_r3");
    let mut tx = c.start_transaction(TxOpts::default().set_access_mode(Some(AccessMode::ReadOnly))).unwrap();
    let e = tx.exec_drop(common::my::insert_effect("c10_r3"), ("x".to_string(),)).unwrap_err();
    let code = match &e {
        mysql::Error::MySqlError(m) => Some(m.code),
        _ => None,
    };
    println!("A4RESULT c10 row3 refused code={code:?} detail={e}");
    assert_eq!(code, Some(1792));
}

/// No deferred constraints here: the session is ended from outside after the writes and before COMMIT.
#[test]
fn row5_commit_failure_rolls_back() {
    let s = "c10_r5";
    let mut c = setup(s);
    let mut killer = connect();
    let r = class_a(&mut c, |tx| {
        tx.exec_drop(common::my::insert_effect(s), ("r5".to_string(),))?;
        let id: u64 = tx.query_first("SELECT CONNECTION_ID()")?.expect("id");
        killer.query_drop(format!("KILL CONNECTION {id}"))?;
        Ok(())
    });
    let mut d = connect();
    let n: i64 = d.exec_first(common::my::effect_count(s), ("r5".to_string(),)).unwrap().unwrap();
    println!("A4RESULT c10 row5 commit-error-surfaced={} effect-left={n} detail={:?}", r.is_err(), r.as_ref().err().map(|e| e.to_string()));
    assert!(r.is_err());
    assert_eq!(n, 0);
}
