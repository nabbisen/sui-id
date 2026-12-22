# Held: an SMTP session has no time bound. Finding and fix dispatch

**Written.** 2026-12-14, by the architect, while measuring `smtp` for M5 stage 2 part 4. **For** the implementation role.
**Release** `0.100.0`. **Held outside git** under `.github/SECURITY.md`: it describes what released versions allow.
Nothing tracked names the mechanism until `0.100.0` is published.
**Whose turn it is:** the implementation role's. **They can start now.** Do this **before** part 4's `smtp` worksheet,
because it changes that boundary's code. Part 4's `hibp` worksheet does not depend on it.

## §1: the finding

**Measured at `1fb87041`, by reading, then by one probe.**

- `crates/sui-id-core/src/communication/mail.rs::run_smtp_session` connects, reads the greeting, upgrades, authenticates,
  sends and quits. None of it is wrapped in a time bound.
- The locked libraries add none. `wasm-smtp` 0.15.2 and `wasm-smtp-tokio` 0.15.2 contain no `timeout`, deadline or
  `Duration`, apart from an `is_timeout` error classifier.
- The module comment says *"the SMTP timeout is short — a few seconds"*. The trait says *"Implementations must not block
  longer than their internal timeout"*. Both have been there since `0.22.0` (`2ab60b6c`), the first release with
  outbound mail. No version had the timeout.
- **The probe.** A peer that accepts the TCP connection and never writes was given to `run_smtp_session` (STARTTLS
  mode), inside an outer `tokio::time::timeout` of 20 s. Result: still waiting after 20 s. The probe test was removed
  afterwards, and the tree was left clean.

**What it does in production** (`crates/sui-id/src/runtime/startup.rs`, the `OutboxMailSender`):
- A request only enqueues mail, so no request waits on SMTP.
- **One** `OutboxWorker` loop sends everything, awaiting each `send`. One session that never ends stops **all**
  outbound mail: password-reset links, address verification and change notices. Nothing is logged, and it lasts
  until a restart.
- At a restart, `requeue_stuck_sending` returns the row to `queued`, and the same relay can stall it again.
- The administrator's *Test connection* (`settings.rs`, `test_connection`) is awaited inline, so that request hangs.

**Who can cause it:** the relay, or anyone on the network path between sui-id and the relay who can keep a TCP
connection open and silent. Not a remote caller with no path control.

**Rated by the method's rubric:**
- likelihood **Medium** (a compromised or misbehaving upstream);
- impact **Medium** (denial of service of sign-in recovery);
- rating **Medium**.

## §2: the fix

1. **Bound the whole session**, not each read. Wrap the complete `run_smtp_session` call in
   `tokio::time::timeout`. A per-read bound passes a silent peer and still hangs on one that drips a byte at a time.
   A time-out becomes an ordinary `Err`, worded like the other SMTP errors, for example
   *"SMTP session timed out after 30 s"*.
2. **The value is a constant**, `SMTP_SESSION_TIMEOUT = 30 s`, with no new setting. Expose a `with_session_timeout`
   builder on `SmtpMailSender`, like `HttpHibpClient::with_timeout`, so tests can use a short bound. Both `send` and
   `test_connection` use it.
3. **The worker needs no change of its own.** A timed-out send is a failed attempt, so the existing retry and backoff
   apply. A test still proves it (§3).
4. **Make the two comments true.** State the bound in the module comment and the trait comment, by the constant's
   name.

## §3: tests, each in a sibling test file

1. **A silent peer** (accepts, never writes): `send` returns `Err` within the bound.
2. **A dripping peer** (keeps sending `220-` continuation lines, one every 100 ms, forever): `send` returns `Err` within
   the bound.
3. **`test_connection`** against the silent peer returns `Err` within the bound.
4. **The worker continues.** Queue two rows, with the relay silent for the first. The first is recorded as a failed
   attempt, and the worker goes on to claim the next. Use a real `smtp_config` row and a short bound.

Give each test an **outer** guard, a `tokio::time::timeout` of a few times the bound, and assert on the inner result.
Then the mutation below fails the test instead of hanging the suite.

**Mutation:** remove the wrapper (call `run_smtp_session` directly). Tests 1 to 3 must fail. Report each failure line.
Restore from a copy, and show `git status` clean.

## §4: disclosure, as for `0.99.0`

- Commit messages and the CHANGELOG *Security* entry state the mechanism only. For example: *"SMTP: each session is
  bounded to 30 seconds"*. No "attacker", no "stops all mail".
- Nothing in `rfcs/` or `docs/` describes the effect until the publish. At the publish, the architect adds it to an
  exposure note, as `0.99.0`'s was, with the first affected release confirmed.

## §5: the return

To `.git-exclude/review-requests/0.100.0-smtp-session-bound-<date>.md`:
- the baseline (`git log -1 main`) and the branch head;
- each test's quoted assertion, and the mutation's failure lines;
- `fmt`, both clippy runs, and `cargo test --list` printing each new test exactly once;
- G16 and A3.4.

Work on a local branch, `fix/0.100.0-smtp-session-bound`. The architect reviews it and lands it.

## Landed 2026-12-14

The fix landed on `main` with part 4 (`a59db15b`, by the rebase; part 4's head is `3f113f3f`). `0.100.0`'s release prep
still needs the CHANGELOG *Security* bullet, worded as §4 says: the mechanism only. Unreleased was empty at landing.
At the publish: the exposure note, with the first affected release confirmed.
