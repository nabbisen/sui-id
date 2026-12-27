# RFC 108: closure, assessed 2026-12-27

**Written.** By the architect, on `main` at `c1a7d1cc`, the released `0.101.0` code. The architect wrote the RFC, so this is not independent.
**Outcome.** RFC 108 stays in `accepted/`. Four of its twelve conditions are held in full: R3, R5, R9 and R11. The other eight are held in part. **The product passes every missing test, so no defect was found.** The repair is [closure tests](closure-tests-2026-12-27.md), part C.

**Evidence.** **R**: a mutation in the stage's returns or checks. **A**: a fault the architect planted, in one throwaway build, each behind a switch ([the faults](evidence-0.101.0/closure-faults.patch.txt), named `c_…`).
With every switch off, all 1,148 end-to-end tests pass. Each fault ran against 492 related tests. Each that survived then ran, together with others, against the whole end-to-end suite and every unit test.

| Condition | Holds | Caught | Survived |
|---|---|---|---|
| R1. From the rendered page to the change and its event | in part | *Disable* doing nothing; the return after a fresh proof, for each action | the *Disable* page sending *enable*, and the reverse; *Enable* doing nothing. **No test enables an app** |
| R2. The confirmation token and the fresh proof are required | in part | the fresh proof (the `door_…` tests, R) | the token no longer required: disabling or enabling an app, rotating a secret, rotating the signing key |
| R3. An app without a secret is not offered rotation | yes | offered to every app (A); the direct address (R) | |
<<<<<<< Updated upstream
| R4. Each result is seen; an unknown value shows nothing | in part | each result (R); an unknown value on the sessions page | an unknown value on the overview page |
=======
| R4. Each result is seen; an unknown value shows nothing | in part | each result (R); an unknown value on the sessions page (A) | an unknown value on the overview page |
>>>>>>> Stashed changes
| R5. An address on another site is never carried | yes | the check removed (R); each form it refuses is in its unit tests | |
| R6. A true 403 page, whose link works for its reader | in part | the words, for each reader (R) | the link leading back to a page that refuses them |
| R7. No passkey registration by IP address; offered by host name | in part | the start route's refusal (R) | offered on an IP address; never offered; the reason not shown |
| R8. The protocol endpoints answer in JSON | in part | a wrong content type (A) | a missing field and a repeated field |
| R9. The guard fails when it should | yes | a button posting straight to a route that needs confirmation (A); a hidden field removed; an unreachable page (R) | |
<<<<<<< Updated upstream
| R10. Everyone lands on their own home | in part | authenticator code, recovery code, passkey, provider, password as an ordinary user and as an administrator, `/` as an ordinary user and as an administrator | by directory; the sign-in page opened while signed in, as an ordinary user; an auditor by password, by `/`, and by a provider with a second factor |
| R11. An ordinary user asking for an admin page is refused, and nothing is written | yes | any audience accepted; the same for a directory account; only the exact address `/admin` protected (A) | |
| R12. The same words before and after a wrong password | in part | the administrators' words with no destination (R) | the general words after a wrong password, whatever page was asked for; a person's own-account words when none was |
=======
| R10. Everyone lands on their own home | in part | authenticator code, recovery code, passkey, provider, password as an ordinary user and as an administrator, `/` as an ordinary user and as an administrator (R, A) | by directory; the sign-in page opened while signed in, as an ordinary user; an auditor by password, by `/`, and by a provider with a second factor |
| R11. An ordinary user asking for an admin page is refused, and nothing is written | yes | any audience accepted; the same for a directory account; only the exact address `/admin` protected (A) | |
| R12. The same words before and after a wrong password | in part | the administrators' words with no destination (A) | the general words after a wrong password, whatever page was asked for; a person's own-account words when none was |
>>>>>>> Stashed changes

**One assertion could never fail.** `r108_c7_passkey_origin` checks that the page holds neither `register_passkey` nor `webauthn-register-form`. No page of sui-id has ever held either: the form is `passkey-register-form`.

**One fault changes nothing**, and is not counted: a new account from a provider sent to the console only if it may read it. A new account is always an ordinary user's.

**Seen while running, and not a finding about this RFC.** Tests that start a real server choose a free port and then use it. With several suites on one machine, two can choose the same one, and a test fails with *Address already in use*. They pass when run alone.

**What remains.** Part C lands and is reviewed. It changes no shipped code, so I read *Released* as met by `0.101.0`, and the RFC can close then.
