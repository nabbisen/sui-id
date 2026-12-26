//! `0.101.0` stage 4 — `[log] file` and `[log] format` together, on the
//! real binary: the subscriber is installed once per process, so no
//! in-process test can see what it writes.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_sui-id");
const REQUEST_ID: &str = "r147-log-output-probe";

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One GET that carries `REQUEST_ID`; `None` while nothing listens yet.
fn get(port: u16) -> Option<String> {
    let mut conn = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    conn.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    write!(
        conn,
        "GET /setup HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Request-Id: {REQUEST_ID}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut answer = String::new();
    conn.read_to_string(&mut answer).ok()?;
    Some(answer)
}

/// Runs the server with `[log] file` set, sends one request, and returns
/// what it wrote to stdout and to the one log file, with that file's name.
fn logs_of_one_request(format: &str) -> (String, String, String) {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    let home = tempfile::tempdir().expect("tempdir");
    let logs = home.path().join("logs");
    let sample = Command::new(BIN)
        .args(["config", "sample"])
        .output()
        .expect("sample");
    let mut cfg: toml::Table = String::from_utf8(sample.stdout)
        .expect("utf8")
        .parse()
        .expect("sample parses");
    let mut set = |section: &str, key: &str, value: String| {
        cfg[section]
            .as_table_mut()
            .expect("section")
            .insert(key.to_owned(), toml::Value::String(value));
    };
    set("server", "listen_addr", format!("127.0.0.1:{port}"));
    set("log", "format", format.to_owned());
    set("log", "file", logs.display().to_string());
    let cfg_path = home.path().join("c.toml");
    std::fs::write(&cfg_path, toml::to_string(&cfg).expect("toml")).expect("write");

    let out_path = home.path().join("stdout");
    let _server = KillOnDrop(
        Command::new(BIN)
            .args(["serve", "--config"])
            .arg(&cfg_path)
            .current_dir(home.path())
            .stdout(std::fs::File::create(&out_path).expect("stdout file"))
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn"),
    );

    let read = |path: &Path| std::fs::read_to_string(path).unwrap_or_default();
    let start = Instant::now();
    let mut asked = false;
    loop {
        asked = asked || get(port).is_some_and(|a| a.starts_with("HTTP/1.1 200"));
        let files: Vec<_> = std::fs::read_dir(&logs)
            .map(|d| d.map(|e| e.expect("entry").path()).collect())
            .unwrap_or_default();
        if let (true, [file, ..]) = (asked, files.as_slice()) {
            let (stdout, text) = (read(&out_path), read(file));
            // Complete lines only: the file has its own writer thread.
            let done = |s: &str| s.contains("request completed") && s.ends_with('\n');
            if done(&stdout) && done(&text) {
                let name = file.file_name().expect("name").to_string_lossy();
                return (stdout, text, name.into_owned());
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "no request logged in 60s: stdout={}",
            read(&out_path)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn json_stays_json_when_a_log_file_is_set() {
    let (stdout, file, _) = logs_of_one_request("json");
    for (place, text) in [("stdout", stdout), ("the file", file)] {
        for line in text.lines() {
            let record: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("{place} holds a line that is not JSON ({e}): {line}"));
            assert!(record["timestamp"].is_string(), "{place}: {line}");
        }
        assert!(text.contains(REQUEST_ID), "{place} lacks the request");
    }
}

#[test]
fn a_plain_log_file_can_be_searched_by_request_id_and_has_its_documented_name() {
    let (_, file, name) = logs_of_one_request("fmt");
    assert!(!file.contains('\u{1b}'), "colour codes in the file: {file}");
    assert!(
        file.contains(&format!("request_id={REQUEST_ID}")),
        "no line answers a search for request_id=: {file}"
    );

    let date = name
        .strip_prefix("sui-id.log.")
        .unwrap_or_else(|| panic!("the log file is named {name}"));
    chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").expect("a date");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for doc in [
        root.join("sui-id.example.toml"),
        root.join("../../docs/src/reference/configuration.md"),
    ] {
        let text = std::fs::read_to_string(&doc).expect("read");
        assert!(
            text.contains("sui-id.log.YYYY-MM-DD"),
            "{} names the log file another way",
            doc.display()
        );
    }
}
