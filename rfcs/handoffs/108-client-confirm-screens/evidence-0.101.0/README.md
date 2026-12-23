# The scripts behind the `0.101.0` proposal

Measurements for [the proposal](../cycle-and-0.101.0-scope-2026-12-23.md), kept as they ran on 2026-12-23. They are not
tests, and nothing runs them.

| Script | What it measured |
|---|---|
| `client-buttons-and-request-ids.py` | the client buttons, as rendered and with the missing field; request IDs under parallel requests; file modes |
| `form-sweep.py` | every reachable form, submitted as rendered |
| `two-sessions.py` | *Sign out all other sessions*, with a real second session |
| `backup-checks.py` | `backup verify` against `backup restore`; the modes of the files sui-id creates |
| `sign-in-walk.py`, `sign-in-walk-second-factor.py` | where each kind of person lands after signing in. They take a new directory holding an empty `data/`, the binary, and a port |
| `home-prototype.patch.txt` | the prototype of C10 that those two walked. A sketch: it was never reviewed, and some of its words on screen are still wrong |
| `restore-over-a-crash.py` | a restore after the server was killed, with the old log left and with it removed. Takes a new directory, then the binary |
| `stage-1-check-prototype.patch.txt` | fixes F1 to F3 of the stage 1 check, with their three tests. Applies to `107b7ee3` |
| `stage-1-check-planted-faults.patch.txt` | the four groups of faults that no test noticed. Applies to `107b7ee3`; **never merge it** |
| `stage-1-check-2-guard.patch.txt` | the guard with its destructive buttons really pressed (G1). Applies to `2fa9663e` |
| `backup-damaged-page.py` | a damaged page that `verify` refuses and `restore` installs. Runs after `backup-checks.py` |

The first three in this list by name (`client-`, `form-`, `two-`) take a new directory holding an empty `data/`, then the path of a `sui-id` binary. The two `backup-` scripts take a
directory that holds a copy of `backup-checks.py` and an `a/` where `sui-id init` has run, then the binary. Each starts sui-id
on loopback only, with the development credentials it prints.
