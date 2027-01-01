# Held: refused federated second factors name nobody, and the fifth is not recorded (2026-12-28)

> **Published 2027-01-01, after `0.102.0` fixed it.** Until then it was kept outside git. The text below is as it was written; the [exposure note](exposure-0.102.0-2027-01-01.md) says what is true now.

> **Held outside git** (`.github/SECURITY.md`). Unfixed. **No tracked file, commit message or public text may name the
> mechanism until the fix ships.** Found by the architect while verifying `0.102.0`'s scope.
> **Approved** 2026-12-28 by `@nabbisen`: *"Yes. Accepted. Verify carefully it matches my fundamental philosophy."*, to
> the question *"may the dev team fix the missing second-factor audit records first in `0.102.0`?"*
> **Ready to start, before RFC 104's stage 1.**

## §1: the defect

An account that signs in through an identity provider and holds a second factor in sui-id gets five attempts at it.

1. **The fifth wrong attempt, which ends the sign-in, is never recorded.** `AUDIT_MFA_EXHAUSTED_DESCRIPTOR`
   (`repos/federation_mfa_pending.rs:631`) requires `attempt_limit`. Its only writer, `emit_f03_event`
   (`commands.rs`, `AttemptsExhausted`), gives `reason`. `emit_must_attempt` refuses the row and logs an error.
2. **`auth.federation.mfa_rejected` and `auth.federation.mfa_invalidated` record no actor and no target,** although the
   descriptors require both, and the matrix promises the user's identifier. `emit_must_attempt` does not check either.

The matrix says that all three carry the user's identifier, and that the fifth carries `reason`.

## §2: measured, at tag `0.101.0`

`f03_fifth_wrong_proof_exhausts_and_clears_continuation`, with the audit rows printed after the fifth proof:

    auth.federation.mfa_rejected actor=NULL target=NULL denied reason=malformed     (four times)

No fifth row. The test passes, because it never reads the audit log.

## §3: what it costs

**The limit itself holds:** the sign-in ends at the fifth attempt, and nobody gets in through this.
**Actor and gain:** someone who already controls a person's account at the identity provider, and is guessing the second
factor. The administrator sees refusals that name nobody, never sees that the limit was reached, and the person's own
page shows nothing. The application log has an error line about a missing attribute.

## §4: the fix

1. `AUDIT_MFA_EXHAUSTED_DESCRIPTOR` requires `reason`, as the matrix says. `attempt_limit` goes: it was always 5.
2. `F03Outcome`'s three refusals carry the account from the pending row, read in the same transaction. Actor and target
   are that account.
3. `emit_must_attempt` logs an error when a required actor or target is missing, **and still writes the row**. A refusal
   with a gap in it is better evidence than none. A missing required *attribute* keeps today's behaviour (no row, an
   error logged): `emit_must_attempt_reports_failed_when_a_required_attribute_is_missing` holds that on purpose, and the
   guard below keeps it from happening. *(Changed 2026-12-28, in the check after approval: the first draft reversed it.)*
4. **Guard:** a test drives every must-attempt event through its real writer and asserts the row: name, actor, target,
   and required attributes. Planted faults: remove `reason` from one writer; pass no actor in another; add a required
   attribute that no writer gives.

Also assert that the person's own page shows the refusals.

## §5: when

**Recommended: first in `0.102.0`, before RFC 104's stage 1,** which touches the same rows. It needs no RFC: it makes the
code do what RFC 096-B1 and the matrix already say. A separate `0.101.1` is not recommended: the limit holds, and the
actor must already own the identity provider account.

## §6: dispatch

**For** the implementation role. **Baseline.** `main` at the commit that accepts RFC 104. **Branch.** `0.102.0-stage-1`, as
its first commit, so that it is one series with RFC 104's stage 1.

- **Nothing public names the fault:** not the commit message, a comment, a test's name, or the CHANGELOG. Say what the
  code does now: *federated second-factor events record the account*.
- Update the matrix and `audit-events.md` only if they are wrong after the fix. They already promise this behaviour.
- **Return it separately,** in `.git-exclude/review-requests/`, with the three faults of §4.4 and the test that each
  turned red. You may go on with stage 1 without waiting for my review.
- **The CHANGELOG line and the exposure note** are mine, at the release.

**Checked against both principles.** One rule for every event, and a guard that drives the real writers. The
administrator sees whose account it is, and the person sees attempts on their own account. Those rows carry no note there,
so nothing about the provider leaks.
