# RFC 156: design review record, 2026-12-08

**Reviewer and approver.** `@nabbisen`, who did not author the RFC.
**Not independent of.** The architect's own check of each recommendation against the project's two principles, made
at `@nabbisen`'s request before each question. The implementation role did not see the RFC before it was accepted.
**Reviewed.** The decisions that shaped RFC 156, then RFC 156 as written.

## Round 1: what to do, and when

The answers, verbatim, each the architect's recommendation:
- **The release:** *"Security release 0.98.1 (Recommended)"*.
- **What authorizes the actions:** *"Fresh step-up (Recommended)"*.
- **The client pages:** *"Gate the client form pages (Recommended)"*.

Then, before anything was recorded: *"Wait. Verify carefully each of them matches my fundamental philosophy."* The
architect checked again, and corrected the recommendations it put next.

## Round 2: the shape of the RFC

The answers, verbatim:
- **A governing RFC for the release:** *"Yes, held RFC 156 (Recommended)"*.
- **Which user-management actions:** *"Gate role changes only (Recommended)"*. Creating a user stays ungated (§7).
- **Viewing a client:** *"Read-only until Edit (Recommended)"*. This became D5's view and edit split.

## Round 3: the RFC

The five points new in the RFC were put in the question: S12 and its migration; an unchanged mode records nothing; the
system principal widened to dev mode's seeding; the client view route; the interim three-transaction save. The answer,
verbatim: *"Accept as written (Recommended)"*.

## After acceptance

On 2026-12-09, the architect amended D5 after reviewing the implementation: creation has no door redirect either, and
every lapse notice links to the step-up page in a new tab. The RFC's *Amended* records this as the architect's design
fault, not as a decision of the reviewer's.
