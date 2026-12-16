//! `0.99.0` stage 1 §3.5: coverage for `step_up_catalogue::check`, which
//! compares `docs/src/reference/audit-events.md`'s opening paragraph
//! (every event whose own row names `step_up`) against the set of
//! reachable descriptors that actually carry a `step_up` attribute. Same
//! fixture shape as `columns_fixtures.rs` -- the whole `audit-structure`
//! pipeline runs, so a minimal fixture satisfying the earlier checks too
//! is needed for the baseline to be green.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_xtask");

const COMMANDS_RS: &str = r#"const STEP_UP_ATTRIBUTE: AttributeSpec = AttributeSpec {
    name: "step_up",
    description: "what authorized the action",
    required: true,
};

static U01_CREATE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserCreate,
    name: "user.create",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[],
};

static U02_DISABLE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserDisable,
    name: "user.disable",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec { name: "reason", description: "why", required: false },
        STEP_UP_ATTRIBUTE,
    ],
};

static U07_RESET: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::MfaAdminReset,
    name: "mfa.admin_reset",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Optional,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec { name: "totp", description: "", required: false },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    command U01 = "U01" {
        system_principal: forbidden;
        enum U01Event { Created => &U01_CREATE, }
    }
}

crate::declare_write_command! {
    command U02 = "U02" {
        system_principal: forbidden;
        enum U02Event { Disabled => &U02_DISABLE, }
    }
}

crate::declare_write_command! {
    command U07 = "U07" {
        system_principal: permitted;
        enum U07Event { Reset => &U07_RESET, }
    }
}
"#;

const WRITE_COMMANDS_TOML: &str = r#"# header

[[command]]
id = "U01"
class = "A"
status = "implemented"
sealed = true
owner = "o"
rationale = "r"
mutation_surface = "`m`"
files = ["crates/sui-id-store/src/repos/things.rs"]
test_id = "none -- fixture, not meant to resolve"
event = ["user.create"]
descriptor = ["U01_CREATE"]
self_service = false

[[command]]
id = "U02"
class = "A"
status = "implemented"
sealed = true
owner = "o"
rationale = "r"
mutation_surface = "`m`"
files = ["crates/sui-id-store/src/repos/things.rs"]
test_id = "none -- fixture, not meant to resolve"
event = ["user.disable"]
descriptor = ["U02_DISABLE"]
self_service = false

[[command]]
id = "U07"
class = "A"
status = "implemented"
sealed = true
owner = "o"
rationale = "r"
mutation_surface = "`m`"
files = ["crates/sui-id-store/src/repos/things.rs"]
test_id = "none -- fixture, not meant to resolve"
event = ["mfa.admin_reset"]
descriptor = ["U07_RESET"]
self_service = false
"#;

const MATRIX: &str = "\
# Audit coverage matrix

## Atomicity classes

| Class | Guarantee |
|---|---|
| **A** | atomic |

### Users

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `user.create` | Create user | admin user id | new user id | — | A |
| `user.disable` | Disable | admin user id | target | reason (optional); `step_up` (required) | A |
| `mfa.admin_reset` | Reset | admin user id; none for the CLI | target | `totp=…`; `step_up` (required) | A |
";

const AUDIT_EVENTS_MD: &str = "\
# Audit event reference

## User management events

Every event below whose own row names a `step_up` attribute records what authorized it, in a `step_up` note field, written in the same transaction as the action: `user.disable` and `mfa.admin_reset`. Every gated command records it; the two enrolment starts and the two confirmation-screen-only renders write no event at all.
";

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let f = Self {
            dir: tempfile::tempdir().expect("tempdir"),
        };
        f.write("crates/sui-id-store/src/commands.rs", COMMANDS_RS);
        f.write("crates/sui-id-store/src/repos/things.rs", "// a repo\n");
        f.write("contracts/write-commands.toml", WRITE_COMMANDS_TOML);
        f.write(
            "contracts/write-authority.toml",
            "version = 1\nallowed_files = []\n",
        );
        f.write("contracts/audit-coverage-matrix.md", MATRIX);
        f.write("docs/src/reference/audit-events.md", AUDIT_EVENTS_MD);
        f
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.path().join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(path, text).expect("write");
    }

    fn doc(&self, old: &str, new: &str) {
        let text = AUDIT_EVENTS_MD.replace(old, new);
        assert_ne!(text, AUDIT_EVENTS_MD, "mutation did not apply: {old:?}");
        self.write("docs/src/reference/audit-events.md", &text);
    }

    fn run_gate(&self) -> Output {
        Command::new(BIN)
            .arg("audit-structure")
            .arg("--root")
            .arg(self.dir.path())
            .arg("--policy")
            .arg("contracts/write-authority.toml")
            .arg("--commands")
            .arg("contracts/write-commands.toml")
            .arg("--matrix")
            .arg("contracts/audit-coverage-matrix.md")
            .output()
            .expect("run xtask")
    }

    fn assert_green(&self) {
        let out = self.run_gate();
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    }

    fn assert_red(&self, needles: &[&str]) {
        let out = self.run_gate();
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        let text = stderr(&out);
        for needle in needles {
            assert!(text.contains(needle), "missing {needle:?} in: {text}");
        }
    }
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn baseline_is_green_and_says_what_it_read() {
    let f = Fixture::new();
    let out = f.run_gate();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("names 2 event(s)"), "{text}");
    assert!(text.contains("2 reachable descriptor(s) record"), "{text}");
}

/// Reordering the two names, or adding unrelated prose elsewhere in the
/// doc, must not trip the comparison: it reads backticked names, not
/// position or wording.
#[test]
fn reordering_the_names_and_adding_unrelated_prose_stays_green() {
    let f = Fixture::new();
    f.doc(
        "`user.disable` and `mfa.admin_reset`",
        "`mfa.admin_reset` and `user.disable`, in that order this time",
    );
    f.assert_green();
}

/// `0.99.0` stage 1 §3.5's own mutation: drop one event from the
/// catalogue's opening list. Source still names it; the doc no longer
/// does.
#[test]
fn dropping_an_event_from_the_catalogues_list_is_caught() {
    let f = Fixture::new();
    f.doc(" and `mfa.admin_reset`", "");
    f.assert_red(&["(step-up-catalogue) mfa.admin_reset records `step_up` but is not in"]);
}

#[test]
fn an_event_named_in_the_catalogue_with_no_reachable_step_up_descriptor_is_caught() {
    let f = Fixture::new();
    f.doc(
        "`user.disable` and `mfa.admin_reset`",
        "`user.disable`, `mfa.admin_reset` and `user.create`",
    );
    f.assert_red(&[
        "(step-up-catalogue) user.create is in",
        "no reachable descriptor",
    ]);
}
