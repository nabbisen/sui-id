use c8_diesel::*;
use diesel::prelude::*;
use diesel::sql_types::Text;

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
    (count_one(&mut c, common::forks(s)), count_one(&mut c, common::rows(s)))
}

#[test]
fn row1_body_is_a_synchronous_closure() {
    let mut c = setup("c8_r1");
    append(&mut c, "c8_r1", "x", true).unwrap();
    println!("A4RESULT c8 row1 body=synchronous-closure (probe_await must fail to build)");
}

#[test]
fn row2_locked_chain_never_forks() {
    let (f, r) = concurrent("c8_r2l", true);
    println!("A4RESULT c8 row2 locked forks={f} rows={r}");
    assert_eq!(f, 0);
    assert_eq!(r, (common::WORKERS * common::APPENDS) as i64);
}

#[test]
fn row2_mutation_unlocked_chain() {
    let (f, r) = concurrent("c8_r2u", false);
    println!("A4RESULT c8 row2-mutation unlocked forks={f} rows={r}");
}

#[test]
fn row3_read_only_refuses_a_write() {
    let mut c = setup("c8_r3");
    let r: Result<(), diesel::result::Error> = c.build_transaction().read_only().run(|c| {
        diesel::sql_query(common::insert_effect("c8_r3"))
            .bind::<Text, _>("x".to_string())
            .execute(c)
            .map(|_| ())
    });
    let msg = format!("{:?}", r);
    println!("A4RESULT c8 row3 refused={} detail={msg}", r.is_err());
    assert!(msg.contains("read-only"));
}

#[test]
fn row5_commit_failure_rolls_back() {
    let mut c = setup("c8_r5");
    let r = class_a(&mut c, |c| {
        diesel::sql_query(common::insert_effect("c8_r5")).bind::<Text, _>("r5".to_string()).execute(c)?;
        diesel::sql_query(common::insert_fail("c8_r5")).execute(c)?;
        Ok(())
    });
    let n = diesel::sql_query(common::effect_count("c8_r5"))
        .bind::<Text, _>("r5".to_string())
        .get_result::<N>(&mut c)
        .expect("count")
        .n;
    println!("A4RESULT c8 row5 commit-error-surfaced={} effect-left={n}", r.is_err());
    assert!(r.is_err());
    assert_eq!(n, 0);
}
