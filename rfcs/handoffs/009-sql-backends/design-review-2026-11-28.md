# RFC 009: the design review record, 2026-11-28

**RFC.** [`../../accepted/009-sql-backends.md`](../../accepted/009-sql-backends.md)
**Reviewer.** `@nabbisen`, the accountable owner. He did not author it; the architect did.
**What was put to him.** RFC 009 as refreshed on 2026-11-25 (`90785a1`), with its direction recorded on 2026-11-26
(`ccbf3d6`, the last change to the RFC before this review). The architect asked, as the second of three decisions:
*"RFC 009: review it, and grant stage 1's freeze exception for the cycle after Q, or keep the freeze until after M6/M7."*
**Outcome.** Accepted, 2026-11-28, with stage 1's freeze exception.
**Written.** 2026-12-01, by the architect. **This record was due with the acceptance and was not written then.** RFC 009
stayed in `proposed/`, marked *Proposed*, for three days after it was accepted. The three-themes plan said the move would
follow *"with this plan's records"*. It did not.

## The record, in his words

`@nabbisen`, 2026-11-28, answering the three decisions in order:

> 1. Yes. Multi-tenancy is required.
> 2. Accepted.
> 3. Not necessarily required. SeaORM was just an example of mine. Besides, SeaORM was preferred to Diesel by me - although
>    I do not know the latest status  on Diesel.

The second answer is this RFC's review and acceptance, and the grant of stage 1's freeze exception.

## What the acceptance covers, and what came after it

- **The RFC's text as it stood at `ccbf3d6`.** It has not changed since.
- **Stage 1's freeze exception.** It was granted for *"the cycle after Q"*. On the same day, the
  [three-themes plan](three-themes-plan-2026-11-28.md) proposed moving it to cycle S, directly after cycle R (§6, decision
  1), because cycle R is itself the cycle after Q and is store-heavy. `@nabbisen` authorized that plan: *"The plan is
  authorized."* The exception is unchanged; only its cycle moved.
- **Not covered, and still to come as RFC 009's amendments, each put to him for acceptance** (the plan's §4 and §7):
  - A2, stage 1 re-specified with tenancy's scope (C1–C3);
  - A4's reordering of stages 1 and 2, with the driver prototype's measurement (C4).
