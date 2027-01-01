//! PROTOTYPE, never merged: a driver-neutral layer with the shape the store already uses.
#![allow(missing_docs, clippy::all)]
use chrono::{DateTime, Utc};
use std::{cell::RefCell, ops::Deref, rc::Rc};

#[derive(Debug, Clone, PartialEq)]
pub enum Value { Null, Integer(i64), Real(f64), Text(String), Blob(Vec<u8>) }
pub mod types { pub use super::{Type, Value}; }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type { Null, Integer, Real, Text, Blob }

type Any = Box<dyn std::error::Error + Send + Sync + 'static>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode { ConstraintViolation, Unknown }
#[derive(Debug, Clone, Copy)]
pub struct Failure { pub code: ErrorCode }
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("query returned no rows")] QueryReturnedNoRows,
    #[error("column {0} could not be read: {2}")] FromSqlConversionFailure(usize, Type, #[source] Any),
    #[error("{1:?}")] SqliteFailure(Failure, Option<String>),
    #[error("invalid query")] InvalidQuery,
    #[error(transparent)] Engine(Any),
}
pub type Result<T, E = Error> = std::result::Result<T, E>;
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::QueryReturnedNoRows => Self::QueryReturnedNoRows,
            rusqlite::Error::SqliteFailure(f, m) => Self::SqliteFailure(Failure { code:
                if f.code == rusqlite::ErrorCode::ConstraintViolation { ErrorCode::ConstraintViolation } else { ErrorCode::Unknown } }, m),
            e => Self::Engine(Box::new(e)),
        }
    }
}
#[cfg(feature = "proto-pg")]
impl From<postgres::Error> for Error {
    fn from(e: postgres::Error) -> Self {
        match e.code().map(|c| c.code()) {
            Some(c) if c.starts_with("23") => Self::SqliteFailure(Failure { code: ErrorCode::ConstraintViolation }, Some(e.to_string())),
            _ => Self::Engine(Box::new(e)),
        }
    }
}

pub trait ToSql { fn value(&self) -> Value; }
impl<T: ToSql + ?Sized> ToSql for &T { fn value(&self) -> Value { (**self).value() } }
impl<T: ToSql> ToSql for Option<T> { fn value(&self) -> Value { self.as_ref().map_or(Value::Null, ToSql::value) } }
impl ToSql for Value { fn value(&self) -> Value { self.clone() } }
impl ToSql for str { fn value(&self) -> Value { Value::Text(self.to_owned()) } }
impl ToSql for String { fn value(&self) -> Value { Value::Text(self.clone()) } }
impl ToSql for std::borrow::Cow<'_, str> { fn value(&self) -> Value { Value::Text(self.to_string()) } }
impl ToSql for [u8] { fn value(&self) -> Value { Value::Blob(self.to_vec()) } }
impl ToSql for Vec<u8> { fn value(&self) -> Value { Value::Blob(self.clone()) } }
impl<const N: usize> ToSql for [u8; N] { fn value(&self) -> Value { Value::Blob(self.to_vec()) } }
impl ToSql for bool { fn value(&self) -> Value { Value::Integer(i64::from(*self)) } }
impl ToSql for f64 { fn value(&self) -> Value { Value::Real(*self) } }
// byte for byte what rusqlite writes today
impl ToSql for DateTime<Utc> { fn value(&self) -> Value { Value::Text(self.format("%F %T%.f%:z").to_string()) } }
macro_rules! ints { ($($t:ty),*) => { $(impl ToSql for $t { fn value(&self) -> Value { Value::Integer(*self as i64) } }
    impl FromSql for $t { fn from_value(v: &Value) -> std::result::Result<Self, Any> { match v { Value::Integer(i) => <$t>::try_from(*i).map_err(Into::into), o => bad(o) } } })* } }
pub trait FromSql: Sized { fn from_value(v: &Value) -> std::result::Result<Self, Any>; }
fn bad<T>(v: &Value) -> std::result::Result<T, Any> { Err(format!("unexpected type {v:?}").into()) }
ints!(i64, i32, i16, u8, u16, u32, u64, usize);
impl FromSql for Value { fn from_value(v: &Value) -> std::result::Result<Self, Any> { Ok(v.clone()) } }
impl FromSql for String { fn from_value(v: &Value) -> std::result::Result<Self, Any> { match v { Value::Text(s) => Ok(s.clone()), o => bad(o) } } }
impl FromSql for Vec<u8> { fn from_value(v: &Value) -> std::result::Result<Self, Any> { match v { Value::Blob(s) => Ok(s.clone()), o => bad(o) } } }
impl FromSql for bool { fn from_value(v: &Value) -> std::result::Result<Self, Any> { match v { Value::Integer(i) => Ok(*i != 0), o => bad(o) } } }
impl FromSql for f64 { fn from_value(v: &Value) -> std::result::Result<Self, Any> { match v { Value::Real(i) => Ok(*i), Value::Integer(i) => Ok(*i as f64), o => bad(o) } } }
impl<T: FromSql> FromSql for Option<T> { fn from_value(v: &Value) -> std::result::Result<Self, Any> { if *v == Value::Null { Ok(None) } else { T::from_value(v).map(Some) } } }
impl FromSql for DateTime<Utc> { fn from_value(v: &Value) -> std::result::Result<Self, Any> { match v {
    Value::Text(s) => <Self as rusqlite::types::FromSql>::column_result(rusqlite::types::ValueRef::Text(s.as_bytes())).map_err(Into::into), o => bad(o) } } }

pub trait Params { fn values(self) -> Vec<Value>; }
impl Params for Vec<Value> { fn values(self) -> Vec<Value> { self } }
impl Params for [&dyn ToSql; 0] { fn values(self) -> Vec<Value> { vec![] } }
impl<A: ToSql, B: ToSql> Params for (A, B) { fn values(self) -> Vec<Value> { vec![self.0.value(), self.1.value()] } }
impl Params for () { fn values(self) -> Vec<Value> { vec![] } }
impl Params for &[&dyn ToSql] { fn values(self) -> Vec<Value> { self.iter().map(|v| v.value()).collect() } }
macro_rules! arr { ($($n:literal),*) => { $(impl<T: ToSql> Params for [T; $n] { fn values(self) -> Vec<Value> { self.iter().map(ToSql::value).collect() } })* } }
arr!(1, 2, 3, 4, 5, 6, 7, 8);
pub fn params_from_iter<I: IntoIterator>(i: I) -> Vec<Value> where I::Item: ToSql { i.into_iter().map(|v| v.value()).collect() }
macro_rules! params_ { ($($v:expr),* $(,)?) => { vec![$($crate::sql::ToSql::value(&$v)),*] } }
pub(crate) use params_ as params;

pub struct Row<'a> { names: Rc<Vec<String>>, vals: Vec<Value>, _p: std::marker::PhantomData<&'a ()> }
pub trait Idx { fn at(&self, names: &[String]) -> Result<usize>; }
impl Idx for usize { fn at(&self, _: &[String]) -> Result<usize> { Ok(*self) } }
impl Idx for &str { fn at(&self, n: &[String]) -> Result<usize> { n.iter().position(|x| x == self).ok_or(Error::InvalidQuery) } }
impl Row<'_> {
    pub fn get<I: Idx, T: FromSql>(&self, i: I) -> Result<T> {
        let i = i.at(&self.names)?;
        let v = self.vals.get(i).ok_or(Error::InvalidQuery)?;
        T::from_value(v).map_err(|e| Error::FromSqlConversionFailure(i, match v { Value::Null => Type::Null, Value::Integer(_) => Type::Integer, Value::Real(_) => Type::Real, Value::Text(_) => Type::Text, Value::Blob(_) => Type::Blob }, e))
    }
}

pub use rusqlite::OpenFlags;
pub enum TransactionBehavior { Immediate }
pub enum Connection {
    Sqlite(rusqlite::Connection),
    #[cfg(feature = "proto-pg")]
    Pg(RefCell<PgClient>),
}
impl From<rusqlite::Connection> for Connection { fn from(c: rusqlite::Connection) -> Self { Self::Sqlite(c) } }
#[cfg(feature = "proto-pg")]
pub struct PgClient(Option<postgres::Client>);
#[cfg(feature = "proto-pg")]
impl PgClient { fn run<T: Send>(&mut self, f: impl FnOnce(&mut postgres::Client) -> T + Send) -> T { let c = self.0.as_mut().unwrap(); std::thread::scope(|s| s.spawn(move || f(c)).join().expect("pg thread")) } }
#[cfg(feature = "proto-pg")]
impl Drop for PgClient { fn drop(&mut self) { let c = self.0.take(); let _ = std::thread::spawn(move || drop(c)).join(); } }
#[cfg(feature = "proto-pg")]
pub fn dollar(sql: &str) -> String {
    let mut s = sql.replace("datetime('now')", "to_char(now() at time zone 'utc','YYYY-MM-DD HH24:MI:SS')");
    if let Some(i) = s.find("INSERT OR REPLACE INTO") {
        s.replace_range(i..i + 22, "INSERT INTO");
        let a = s.find('(').unwrap(); let b = s.find(')').unwrap();
        let cols: Vec<String> = s[a + 1..b].split(',').map(|c| c.trim().to_owned()).collect();
        s.push_str(&format!(" ON CONFLICT({}) DO UPDATE SET {}", cols[0], cols.iter().map(|c| format!("{c}=excluded.{c}")).collect::<Vec<_>>().join(",")));
    }
    let sql = s.as_str();
    let mut o = String::with_capacity(sql.len()); let mut it = sql.chars().peekable(); let mut q = false;
    while let Some(c) = it.next() { if c == '\'' { q = !q; } if c == '?' && !q && it.peek().is_some_and(char::is_ascii_digit) { o.push('$') } else { o.push(c) } }
    o
}
#[cfg(feature = "proto-pg")]
#[derive(Debug)] struct P(Value);
#[cfg(feature = "proto-pg")]
impl postgres::types::ToSql for P {
    fn to_sql(&self, t: &postgres::types::Type, b: &mut bytes::BytesMut) -> std::result::Result<postgres::types::IsNull, Any> {
        match &self.0 { Value::Null => Ok(postgres::types::IsNull::Yes), Value::Integer(i) => i.to_sql(t, b), Value::Real(f) => f.to_sql(t, b), Value::Text(s) => s.to_sql(t, b), Value::Blob(v) => v.to_sql(t, b) }
    }
    fn accepts(_: &postgres::types::Type) -> bool { true }
    postgres::types::to_sql_checked!();
}
fn sv(v: Value) -> rusqlite::types::Value { use rusqlite::types::Value as S; match v { Value::Null => S::Null, Value::Integer(i) => S::Integer(i), Value::Real(f) => S::Real(f), Value::Text(s) => S::Text(s), Value::Blob(b) => S::Blob(b) } }
impl Connection {
    pub fn sqlite(&self) -> &rusqlite::Connection { match self { Self::Sqlite(c) => c, #[cfg(feature = "proto-pg")] _ => panic!("not sqlite") } }
    pub fn execute<Q: Params>(&self, sql: &str, p: Q) -> Result<usize> {
        match self {
            Self::Sqlite(c) => Ok(c.execute(sql, rusqlite::params_from_iter(p.values().into_iter().map(sv)))?),
            #[cfg(feature = "proto-pg")]
            Self::Pg(c) => { let v: Vec<P> = p.values().into_iter().map(P).collect(); let r: Vec<&(dyn postgres::types::ToSql + Sync)> = v.iter().map(|x| x as _).collect(); Ok(c.borrow_mut().run(|c| c.execute(dollar(sql).as_str(), &r))? as usize) }
        }
    }
    pub fn execute_batch(&self, sql: &str) -> Result<()> { match self { Self::Sqlite(c) => Ok(c.execute_batch(sql)?), #[cfg(feature = "proto-pg")] Self::Pg(c) => Ok(c.borrow_mut().run(|c| c.batch_execute(sql))?) } }
    fn rows(&self, sql: &str, v: Vec<Value>, max: usize) -> Result<Vec<Row<'static>>> {
        match self {
            Self::Sqlite(c) => {
                let mut st = c.prepare(sql)?; let names = Rc::new(st.column_names().into_iter().map(|s| s.to_owned()).collect::<Vec<_>>()); let n = names.len();
                let mut rs = st.query(rusqlite::params_from_iter(v.into_iter().map(sv)))?; let mut out = vec![];
                while out.len() < max { let Some(r) = rs.next()? else { break }; let mut vals = Vec::with_capacity(n);
                    for i in 0..n { use rusqlite::types::ValueRef as R; vals.push(match r.get_ref(i)? { R::Null => Value::Null, R::Integer(i) => Value::Integer(i), R::Real(f) => Value::Real(f), R::Text(t) => Value::Text(String::from_utf8(t.to_vec()).map_err(|e| Error::FromSqlConversionFailure(i, Type::Text, Box::new(e)))?), R::Blob(b) => Value::Blob(b.to_vec()) }); }
                    out.push(Row { names: names.clone(), vals, _p: std::marker::PhantomData }); }
                Ok(out)
            }
            #[cfg(feature = "proto-pg")]
            Self::Pg(c) => {
                use postgres::types::Type as T;
                let v: Vec<P> = v.into_iter().map(P).collect(); let r: Vec<&(dyn postgres::types::ToSql + Sync)> = v.iter().map(|x| x as _).collect();
                let rs = c.borrow_mut().run(|c| c.query(dollar(sql).as_str(), &r))?; let mut out = vec![];
                for r in rs.iter().take(max) { let names = Rc::new(r.columns().iter().map(|c| c.name().to_owned()).collect()); let mut vals = vec![];
                    for (i, c) in r.columns().iter().enumerate() { let t = c.type_(); vals.push(
                        if *t == T::INT8 { r.try_get::<_, Option<i64>>(i)?.map_or(Value::Null, Value::Integer) } else if *t == T::INT4 { r.try_get::<_, Option<i32>>(i)?.map_or(Value::Null, |x| Value::Integer(x.into())) }
                        else if *t == T::BOOL { r.try_get::<_, Option<bool>>(i)?.map_or(Value::Null, |x| Value::Integer(x.into())) } else if *t == T::BYTEA { r.try_get::<_, Option<Vec<u8>>>(i)?.map_or(Value::Null, Value::Blob) }
                        else { r.try_get::<_, Option<String>>(i)?.map_or(Value::Null, Value::Text) }); }
                    out.push(Row { names, vals, _p: std::marker::PhantomData }); }
                Ok(out)
            }
        }
    }
    pub fn query_row<T, Q: Params, F: FnOnce(&Row<'_>) -> Result<T>>(&self, sql: &str, p: Q, f: F) -> Result<T> { let sql = if !matches!(self, Self::Sqlite(_)) && sql.starts_with("PRAGMA wal_checkpoint") { "SELECT 0::bigint, 0::bigint, 0::bigint" } else { sql }; f(self.rows(sql, p.values(), 1)?.first().ok_or(Error::QueryReturnedNoRows)?) }
    pub fn prepare(&self, sql: &str) -> Result<Statement<'_>> { if let Self::Sqlite(c) = self { c.prepare(sql)?; } Ok(Statement { c: self, sql: sql.to_owned() }) }
    pub fn open(p: impl AsRef<std::path::Path>) -> Result<Self> { Ok(Self::Sqlite(rusqlite::Connection::open(p)?)) }
    pub fn open_with_flags(p: impl AsRef<std::path::Path>, f: OpenFlags) -> Result<Self> { Ok(Self::Sqlite(rusqlite::Connection::open_with_flags(p, f)?)) }
    pub fn open_in_memory() -> Result<Self> { Ok(Self::Sqlite(rusqlite::Connection::open_in_memory()?)) }
    pub fn pragma_update(&self, _: Option<&str>, k: &str, v: impl std::fmt::Display) -> Result<()> { Ok(self.sqlite().pragma_update(None, k, v.to_string())?) }
    pub fn unchecked_transaction(&self) -> Result<Transaction<'_>> { self.execute_batch("BEGIN IMMEDIATE")?; Ok(Transaction { c: self, open: true }) }
    pub fn transaction_with_behavior(&mut self, _: TransactionBehavior) -> Result<Transaction<'_>> { self.transaction_immediate() }
    #[cfg(test)]
    pub fn commit_hook<F: FnMut() -> bool + Send + 'static>(&mut self, f: Option<F>) -> Result<()> { match self { Self::Sqlite(c) => Ok(c.commit_hook(f)?), #[cfg(feature = "proto-pg")] _ => Err(Error::InvalidQuery) } }
    pub fn transaction(&mut self) -> Result<Transaction<'_>> { self.begin("BEGIN IMMEDIATE") }
    pub fn transaction_immediate(&mut self) -> Result<Transaction<'_>> { self.begin("BEGIN IMMEDIATE") }
    fn begin(&mut self, s: &str) -> Result<Transaction<'_>> { self.execute_batch(if matches!(self, Self::Sqlite(_)) { s } else { "BEGIN" })?; Ok(Transaction { c: self, open: true }) }
}
pub struct Transaction<'c> { c: &'c Connection, open: bool }
impl Deref for Transaction<'_> { type Target = Connection; fn deref(&self) -> &Connection { self.c } }
impl Transaction<'_> { pub fn commit(mut self) -> Result<()> { self.c.execute_batch("COMMIT")?; self.open = false; Ok(()) } }
impl Drop for Transaction<'_> { fn drop(&mut self) { if self.open { let _ = self.c.execute_batch("ROLLBACK"); } } }
pub struct Statement<'c> { c: &'c Connection, sql: String }
impl Statement<'_> {
    pub fn readonly(&self) -> bool { if !matches!(self.c, Connection::Sqlite(_)) { return self.sql.trim_start().to_uppercase().starts_with("SELECT") || self.sql.trim_start().to_uppercase().starts_with("WITH"); } self.c.sqlite().prepare(&self.sql).is_ok_and(|s| s.readonly()) }
    pub fn query_row<T, Q: Params, F: FnOnce(&Row<'_>) -> Result<T>>(&mut self, p: Q, f: F) -> Result<T> { self.c.query_row(&self.sql, p, f) }
    pub fn query_map<T, Q: Params, F: FnMut(&Row<'_>) -> Result<T>>(&mut self, p: Q, mut f: F) -> Result<MappedRows<'_, F, T>> { let v: Vec<Result<T>> = self.c.rows(&self.sql, p.values(), usize::MAX)?.iter().map(&mut f).collect(); Ok(MappedRows { v: v.into_iter(), _p: std::marker::PhantomData }) }
    pub fn execute<Q: Params>(&mut self, p: Q) -> Result<usize> { self.c.execute(&self.sql, p) }
}
pub struct MappedRows<'a, F, T = ()> { v: std::vec::IntoIter<Result<T>>, _p: std::marker::PhantomData<(&'a (), F)> }
impl<F, T> Iterator for MappedRows<'_, F, T> { type Item = Result<T>; fn next(&mut self) -> Option<Result<T>> { self.v.next() } }
pub trait OptionalExtension<T> { fn optional(self) -> Result<Option<T>>; }
impl<T> OptionalExtension<T> for Result<T> { fn optional(self) -> Result<Option<T>> { match self { Ok(v) => Ok(Some(v)), Err(Error::QueryReturnedNoRows) => Ok(None), Err(e) => Err(e) } } }

#[cfg(feature = "proto-pg")]
pub fn pg_for_test(seed: &Connection) -> Connection {
    use std::sync::atomic::{AtomicU64, Ordering}; static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::var("PROTO_PG").unwrap();
    let schema = format!("t{}_{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    let c = Connection::Pg(RefCell::new(PgClient(Some(postgres::Client::connect("host=127.0.0.1 port=15432 user=postgres password=x", postgres::NoTls).expect("pg")))));
    c.execute_batch(&format!("CREATE SCHEMA {schema}; SET search_path={schema};")).unwrap();
    c.execute_batch(&std::fs::read_to_string(format!("{dir}/pgtest.sql")).unwrap()).expect("pg schema");
    for t in std::fs::read_to_string(format!("{dir}/order.txt")).unwrap().lines() {
        for r in seed.rows(&format!("SELECT * FROM {t}"), vec![], usize::MAX).unwrap() {
            let cols = r.names.join(","); let ph = (1..=r.vals.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(",");
            c.execute(&format!("INSERT INTO {t}({cols}) VALUES({ph})"), r.vals.clone()).unwrap_or_else(|e| panic!("seed {t}: {e:?}"));
        }
    }
    c
}

#[cfg(test)]
mod bench {
    use super::*;
    #[test]
    fn cost_of_the_layer() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("create table u(id text primary key, a text, b text, c integer, d blob, e text, f text, g text)").unwrap();
        for i in 0..1000 { c.execute("insert into u values(?1,?2,?3,?4,?5,?6,?7,?8)", params![i.to_string(), "x".repeat(36), "y".repeat(90), i, vec![1u8; 32], "z", "z", "2027-01-01 12:00:00+00:00"]).unwrap(); }
        let n = 50_000; let q = "select id,a,b,c,d,e,f,g from u where id=?1";
        for _ in 0..2 {
            let t = std::time::Instant::now(); let mut k = 0usize;
            for i in 0..n { k += c.query_row(q, params![(i % 1000).to_string()], |r| Ok(r.get::<_, String>(1)?.len() + r.get::<_, Vec<u8>>(4)?.len())).unwrap(); }
            let a = t.elapsed(); let t = std::time::Instant::now();
            for i in 0..n { k += c.sqlite().query_row(q, rusqlite::params![(i % 1000).to_string()], |r| Ok(r.get::<_, String>(1)?.len() + r.get::<_, Vec<u8>>(4)?.len())).unwrap(); }
            eprintln!("BENCH neutral {:.2} us, direct {:.2} us ({k})", a.as_secs_f64() * 1e6 / n as f64, t.elapsed().as_secs_f64() * 1e6 / n as f64);
        }
    }
    #[test]
    fn dates_are_written_byte_for_byte_as_the_driver_does() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        for ns in [0u32, 1, 500_000_000, 123_000_000, 123_456_000, 123_456_789, 999_999_999] { for s in [0i64, 1_767_268_800, 253_402_300_799, -1] {
            let d = DateTime::<Utc>::from_timestamp(s, ns).unwrap();
            let want: String = c.query_row("select ?1", [d], |r| r.get(0)).unwrap();
            assert_eq!(d.value(), Value::Text(want)); } }
    }
}
