//! Pre-release repair 2: a backup passphrase is not shown while it is
//! typed. Drives the real `sui-id` binary with its stdin, stdout and
//! stderr attached to a real pseudoterminal (not a pipe), the same shape
//! a human's terminal gives it, so the test exercises the actual
//! `tcgetattr`/`tcsetattr` calls rather than approximating them.

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_sui-id");
const PASS: &str = "correct horse battery staple";

/// A throwaway deployment: a config pointing at a fresh db/key pair
/// under a temp dir, same shape as `r150_r0_backup_env_key.rs`'s `Home`.
struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn db(&self) -> PathBuf {
        self.dir.path().join("t.sqlite")
    }

    fn key(&self) -> PathBuf {
        self.dir.path().join("t.key")
    }

    fn config(&self) -> PathBuf {
        let sample = Command::new(BIN)
            .arg("--print-sample-config")
            .output()
            .expect("sample");
        let mut text = String::from_utf8(sample.stdout).expect("utf8");
        text = text
            .replace("./sui-id.sqlite", &self.db().display().to_string())
            .replace("./sui-id.key", &self.key().display().to_string())
            .replace("127.0.0.1:8801", "127.0.0.1:0");
        let path = self.dir.path().join("cfg.toml");
        std::fs::write(&path, text).expect("config");
        path
    }

    /// Creates `self.db()` and a fresh key file through the real startup
    /// path, so `backup create` has something to back up.
    fn bootstrap(&self, cfg: &Path) {
        let out = Command::new(BIN)
            .args(["admin", "unlock-user", "--username", "nobody", "--config"])
            .arg(cfg)
            .output()
            .expect("bootstrap run");
        assert_eq!(out.status.code(), Some(1));
        assert!(self.db().exists(), "database must exist after bootstrap");
        assert!(self.key().exists(), "key file must exist after bootstrap");
    }
}

/// Opens a fresh pseudoterminal pair. Returns the master, as a `File` so
/// it can be read from, written to, and checked with `tcgetattr`, and
/// the slave's device path.
fn open_pty() -> (File, PathBuf) {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("posix_openpt");
    grantpt(&master).expect("grantpt");
    unlockpt(&master).expect("unlockpt");
    let name: CString = ptsname(&master, Vec::new()).expect("ptsname");
    let path = PathBuf::from(String::from_utf8(name.into_bytes()).expect("utf8 pty path"));
    (File::from(master), path)
}

/// Opens the slave side. `O_NOCTTY` on both ends: this test's own
/// process keeps whatever controlling terminal (or lack of one) it
/// already had, and the child doesn't need one either -- `tcgetattr`
/// and `is_terminal()` work on a pty slave regardless.
fn open_slave(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOCTTY.bits() as i32)
        .open(path)
        .expect("open pty slave")
}

fn echo_is_on(master: &File) -> bool {
    tcgetattr(master)
        .expect("tcgetattr")
        .local_modes
        .contains(LocalModes::ECHO)
}

/// Reads from `master` until `needle` has appeared in the accumulated
/// output, the pty reports an error (every slave-side descriptor
/// closed, e.g. because the child exited), or `timeout` elapses.
/// Returns whatever was collected either way.
fn read_until(master: &mut File, needle: &str, timeout: Duration) -> String {
    rustix::io::ioctl_fionbio(&*master, true).expect("set master nonblocking");
    let deadline = Instant::now() + timeout;
    let mut collected = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                collected.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&collected).contains(needle) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    rustix::io::ioctl_fionbio(&*master, false).ok();
    String::from_utf8_lossy(&collected).into_owned()
}

/// Reads whatever remains until an error or `timeout` elapses, without
/// waiting for any particular text to show up.
fn drain(master: &mut File, timeout: Duration) -> String {
    read_until(master, "\u{0}unreachable needle\u{0}", timeout)
}

/// Spawns `sui-id backup create --to OUT --encrypt --config CFG` with
/// its stdio attached to `slave_path`, dropping this process's own
/// handle to the slave once the child owns its copies -- the only
/// slave-side descriptors left open are then the child's own, so a
/// `read` on the master reports an error once the child exits.
fn spawn_backup_create(cfg: &Path, out: &Path, slave_path: &Path) -> std::process::Child {
    let slave = open_slave(slave_path);
    let child = Command::new(BIN)
        .args(["backup", "create", "--to"])
        .arg(out)
        .args(["--encrypt", "--config"])
        .arg(cfg)
        .stdin(Stdio::from(slave.try_clone().expect("clone for stdin")))
        .stdout(Stdio::from(slave.try_clone().expect("clone for stdout")))
        .stderr(Stdio::from(slave.try_clone().expect("clone for stderr")))
        .spawn()
        .expect("spawn sui-id backup create");
    drop(slave);
    child
}

#[test]
fn the_passphrase_is_never_echoed_and_the_prompt_says_so() {
    let home = Home::new();
    let cfg = home.config();
    home.bootstrap(&cfg);

    let (mut master, slave_path) = open_pty();
    let out = home.dir.path().join("out.tar.enc");
    let mut child = spawn_backup_create(&cfg, &out, &slave_path);

    let first_prompt = read_until(&mut master, "type): ", Duration::from_secs(5));
    assert!(
        first_prompt.contains("Encryption passphrase (not shown while you type): "),
        "expected the documented prompt text, got: {first_prompt:?}"
    );

    writeln!(master, "{PASS}").expect("write passphrase");
    let second_prompt = read_until(&mut master, "type): ", Duration::from_secs(5));
    assert!(
        second_prompt.contains("(again)") && second_prompt.contains("not shown while you type"),
        "expected a second, equally silent prompt, got: {second_prompt:?}"
    );
    writeln!(master, "{PASS}").expect("write passphrase confirmation");

    let status = child.wait().expect("wait for child");
    assert!(status.success());
    assert!(out.exists());

    let rest = drain(&mut master, Duration::from_millis(500));
    let everything = format!("{first_prompt}{second_prompt}{rest}");
    assert!(
        !everything.contains(PASS),
        "the passphrase must never be echoed back: {everything:?}"
    );
}

#[test]
fn terminal_echo_is_restored_after_success_and_after_a_mismatch() {
    // Success: two matching passphrases.
    {
        let home = Home::new();
        let cfg = home.config();
        home.bootstrap(&cfg);
        let (mut master, slave_path) = open_pty();
        let out = home.dir.path().join("out.tar.enc");
        let mut child = spawn_backup_create(&cfg, &out, &slave_path);

        read_until(&mut master, "type): ", Duration::from_secs(5));
        writeln!(master, "{PASS}").expect("write passphrase");
        read_until(&mut master, "type): ", Duration::from_secs(5));
        writeln!(master, "{PASS}").expect("write passphrase confirmation");

        let status = child.wait().expect("wait for child");
        assert!(status.success(), "expected the matching pair to succeed");
        assert!(
            echo_is_on(&master),
            "echo must be restored after a successful read"
        );
    }

    // Two passphrases that differ: the command refuses, and echo is
    // still restored (the error path through the `Drop` guard).
    {
        let home = Home::new();
        let cfg = home.config();
        home.bootstrap(&cfg);
        let (mut master, slave_path) = open_pty();
        let out = home.dir.path().join("out.tar.enc");
        let mut child = spawn_backup_create(&cfg, &out, &slave_path);

        read_until(&mut master, "type): ", Duration::from_secs(5));
        writeln!(master, "first-of-a-mismatched-pair").expect("write passphrase");
        read_until(&mut master, "type): ", Duration::from_secs(5));
        writeln!(master, "second-of-a-mismatched-pair").expect("write passphrase confirmation");

        let status = child.wait().expect("wait for child");
        assert!(!status.success(), "a mismatched pair must be refused");
        assert!(
            echo_is_on(&master),
            "echo must be restored even when the read ends in an error"
        );
        assert!(!out.exists(), "nothing is written on a passphrase mismatch");
    }
}

#[test]
fn piped_stdin_still_works_with_the_plain_prompt() {
    let home = Home::new();
    let cfg = home.config();
    home.bootstrap(&cfg);
    let out = home.dir.path().join("out.tar.enc");

    let mut child = Command::new(BIN)
        .args(["backup", "create", "--to"])
        .arg(&out)
        .args(["--encrypt", "--config"])
        .arg(&cfg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sui-id backup create");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(stdin, "{PASS}").expect("write passphrase");
        writeln!(stdin, "{PASS}").expect("write passphrase confirmation");
    }
    let output = child.wait_with_output().expect("wait");
    let err = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{err}");
    assert!(out.exists());
    assert!(
        err.contains("Encryption passphrase: "),
        "a non-terminal stdin keeps the plain prompt, got: {err}"
    );
    assert!(
        !err.contains("not shown while you type"),
        "the tty-only wording must not appear for piped input: {err}"
    );
}
