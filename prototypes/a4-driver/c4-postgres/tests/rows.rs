use c4_postgres::*;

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
    let f: i64 = c.query_one(common::forks(s).as_str(), &[]).unwrap().get(0);
    let r: i64 = c.query_one(common::rows(s).as_str(), &[]).unwrap().get(0);
    (f, r)
}

#[test]
fn row1_body_is_a_synchronous_closure() {
    let mut c = setup("c4_r1");
    append(&mut c, "c4_r1", "x", true).unwrap();
    println!("A4RESULT c4 row1 body=synchronous-closure (probe_await must fail to build)");
}

#[test]
fn row2_locked_chain_never_forks() {
    let (f, r) = concurrent("c4_r2l", true);
    println!("A4RESULT c4 row2 locked forks={f} rows={r}");
    assert_eq!(f, 0);
    assert_eq!(r, (common::WORKERS * common::APPENDS) as i64);
}

#[test]
fn row2_mutation_unlocked_chain() {
    let (f, r) = concurrent("c4_r2u", false);
    println!("A4RESULT c4 row2-mutation unlocked forks={f} rows={r}");
}

#[test]
fn row3_read_only_refuses_a_write() {
    let mut c = setup("c4_r3");
    let mut tx = c.build_transaction().read_only(true).start().unwrap();
    let e = tx.execute(common::insert_effect("c4_r3").as_str(), &[&"x"]).unwrap_err();
    let code = e.code().map(|c| c.code().to_string());
    println!("A4RESULT c4 row3 refused code={code:?}");
    assert_eq!(code.as_deref(), Some("25006"));
}

#[test]
fn row5_commit_failure_rolls_back() {
    let mut c = setup("c4_r5");
    let r = class_a(&mut c, |tx| {
        tx.execute(common::insert_effect("c4_r5").as_str(), &[&"r5"])?;
        tx.execute(common::insert_fail("c4_r5").as_str(), &[])?;
        Ok(())
    });
    let n: i64 = c.query_one(common::effect_count("c4_r5").as_str(), &[&"r5"]).unwrap().get(0);
    println!("A4RESULT c4 row5 commit-error-surfaced={} effect-left={n}", r.is_err());
    assert!(r.is_err());
    assert_eq!(n, 0);
}
