# `0.101.0`: proposed scope

**Decided.** `@nabbisen`, 2026-12-23, on §7: *"Accepted as recommended. Verify carefully it matches my fundamental philosophy."* Q1, Q2 and Q3 are each as
recommended. **§1 to §7 stand as they were when he answered. §8 corrects them, and where they differ, §8 and the RFCs
hold.** §9 is answered: A.

**In one sentence:** every control sui-id offers does what it says, a verified backup restores, and one request keeps one
ID in the logs.

## §1: why this, and not what the plan had next

The plan's next step was M5's last three threat-model worksheets. Before proposing them, I ran the released `0.100.0`
code and pressed what it offers. **Three buttons cannot succeed, for anyone, ever:**

| Button | What happens | Since | Way around it |
|---|---|---|---|
| **Disable / Enable**, on the *Applications* list | always a 400, *"We could not process the request."* | `0.45.0` | none in the product. Deleting the app is possible, and cannot be undone |
| **Rotate signing key**, on *Signing keys* | always the same 400 | `0.45.0` | typing `/admin/signing-keys/rotate-confirm` by hand; no page links to it |
| **Sign out all other sessions**, on a person's own account page | always a 422, shown as *"Failed to deserialize form body: missing field `current_session`"* | `0.95.0`, when the older page whose button worked was removed | signing out each session, one at a time |

**A fourth control is missing.** No page offers *Rotate client secret*, though its route, its guide entry and its result
page exist.

**What this costs people:**
- An app that registers itself starts disabled. The documentation says an administrator enables it in the console, and
  the console cannot. Self-registration therefore cannot be completed.
- An operator whose signing key may have leaked follows the guide to *Rotate signing key*, and is refused.
- A person who suspects someone else is signed in presses the one button made for that, and gets an error.

**The defects fail safe:** each refuses and says so, and none lets anyone do what they should not. That is why this can be
written here, and why it is not a security release. It fails the project's second principle completely, and it makes the
threat-model work wrong to do first: a worksheet for the browser boundary would describe controls that cannot be used.

**Two of these were known.** RFC 108 recorded the first and the fourth on 2026-09-16. It stayed *Proposed*, in a list of
titles, through every release since. Not scheduling it was the architect's miss.

## §2: how it was measured

- A `0.100.0` debug build, run with `sui-id dev` in a throwaway directory.
- A script signed in, followed every link (36 pages), and submitted each of the 25 forms **exactly as the page rendered
  it**. It then read the server's log for the reason of each refusal.
- **Controls:** the client form with the missing field added succeeds; the typed key-rotation page succeeds; one
  session's own sign-out succeeds, and the other session then ends.
- **Why the tests never saw it:** they build their own requests, with the fields the handler wants. No test submits
  what a page renders.
- **Not covered by the sweep:** federation provider pages, retired names, an auditor's view, and forms that appear only
  after another step. The guard in §3 must cover them.
- The release dates are read from the tags, not run on each.
- The scripts are in [`evidence-0.101.0/`](evidence-0.101.0/).

## §3: stage 1: what is offered, works (RFC 108, widened)

1. **Disable, Enable and Rotate client secret** each lead to a confirmation page, as RFC 108 asks. The page names the
   app, what stops working, and whether it can be undone. *Enable*, for a self-registered app, also shows where it sends
   people. The rotated secret already stays out of the URL (RFC 122), so that part of RFC 108 is done.
2. **Rotate signing key** links to the confirmation page that exists.
3. **Sign out all other sessions**: remove the field. The handler never reads it; it takes the session from the cookie.
4. **A person's own account page, when signed out.** `/me/security/...` sends them to the administrators' sign-in, which
   refuses an ordinary user: *"This account does not have access to the admin panel."* The same sign-in with
   `next=/me/security/overview` works. The redirect must carry the page they asked for, through the existing same-site
   check.
5. **Register passkey, where passkeys cannot work.** On an IP-address issuer, such as `sui-id dev`'s
   `http://127.0.0.1:8801`, it gives a 500. `sui-id init`'s trial configuration uses the same address, so by reading it
   does the same. Since `0.100.0`, setup sends each new administrator to add a second factor, so a newcomer can meet this
   first. Say that passkeys need a host name, and offer the authenticator app instead of the button.
6. **Every page answers as a page.** An unknown path returns an empty 404, and a malformed `/oauth2/authorize` link
   returns a library's internal message in plain text. Both get sui-id's error page, in the person's language. Endpoints
   that applications call keep their protocol's error format.
7. **The guard, which is the lasting part.** A CI test signs in as each role, walks every page, and submits every form as
   rendered. It fails on any refusal that is not about what the person typed. A page it cannot reach is listed, with the
   reason. **Mutations:** remove one hidden field; point one button at a route that needs confirmation.

## §4: stage 2: a verified backup restores (RFC 106, what remains)

Part of RFC 106 is already done, by RFC 112 and RFC 150. What remains, measured with the `sui-id` command:

| Defect | Measured |
|---|---|
| `verify` passes what `restore` refuses | an archive in a newer format: `verify` exits 0 with a tick; `restore` refuses it |
| `restore` installs a damaged database that `verify` refuses | a damaged index page: `verify` exits 1; `restore` exits 0 and puts it in place |
| A failed write to disk is ignored | read, not run: `sync_all().ok()` when creating a backup and when restoring one |
| A directory that cannot be created is reported as something else | *"creating temp file … Not a directory"* |

**Fix:** one set of checks, which both commands call, so they cannot disagree again. A backup or a restore that was not
written to disk says so and exits non-zero. An operator learns this on the day they test the backup, not on the day they
need it.

## §5: stage 3: one request, one ID (RFC 109)

- **Overlapping requests mix their IDs.** 13 of 88 log lines carried another request's ID beside their own, in a short
  run of parallel requests. RFC 109 describes IDs that go missing. Wrong ones are worse, because an operator tracing an
  incident is led to someone else's request.
- **The error page shows a different ID from the `X-Request-Id` header** for the same request. A person quotes one and a
  proxy's log holds the other. The page, the header and the log should carry the same one. This is added to RFC 109.

## §6: small truths, carried with stage 1 or 2

- **The operator's guide gains a *Sessions* section**, and the session settings' help link points to it. Today it leads
  back to the page the reader is on.
- **One name for each thing on screen:** *admin console* and *two-factor authentication*, in each language. `0.100.0`'s
  documentation uses them; some screens still say *admin panel* and *MFA*.
- **A breach check that got an error is reported as "not checked"**, not as "clean". The password is still accepted, as
  RFC 003 requires; what changes is what the operator can see.
- **`redact_smtp_error`'s comment** says it removes passwords. It does not. Correct the comment.

## What stays out, and why

| Item | Why not now | Where it goes |
|---|---|---|
| **M5: three worksheets, then stage 3** | They describe the console and the command line, which stages 1 and 2 change. Done after, they describe what is true | the next cycle's first item |
| **RFC 104: readable audit events** | Real, and larger: 105 registered events, 28 labels written, none ever shown, in several languages. It deserves its own review | the release after |
| **The database file's permissions** | sui-id creates it readable by other accounts (`0644`), while the guide's `0750` directory protects a documented installation. What to do about existing files needs RFC 099's file-mode rules | RFC 099, after M5 |
| **Storage and tenancy (Phase A, cycles S to V)** | new capability; the freeze and its order stand | unchanged. Phase A's design work continues beside this |
| **`chrono`, sign-in names, other deferred items** | no trigger has been met | the register |

**Beside the release, the architect's own work:** RFC 155's closure, and the same assessment for RFCs 139, 140, 144 and
147, which are listed as *Accepted, not yet done* although much or all of each is built.

## Checked against both principles

**Clean, safe, robust.**
- Each fix removes something: an unread field, a second set of backup checks, a second request ID.
- Nothing is loosened. Every action keeps its confirmation and its fresh proof. The dead buttons are repaired by leading
  to the confirmation, never by dropping it.
- Stage 1's guard covers the class of defect, not only the three found.
- Nothing already accepted by RFC 030, 059, 122, 154 or 156 is reversed.

**Not confusing.**
- *The administrator* can do what the console offers, and learns what will stop before confirming.
- *The ordinary user* reaches their own page, and the button for "someone else may be signed in" works.
- *The newcomer* is not offered a passkey that cannot work.
- *The operator* can trust `verify`, and can trace one request.
- **One cost, stated:** `verify` will fail on some archives it passed before. Those could never have been restored.

## §7: the questions for `@nabbisen`

| | Question | Recommended | The alternative |
|---|---|---|---|
| Q1 | What `0.101.0` is | §3 to §6: what sui-id offers works | M5's worksheets first, with these repairs beside them |
| Q2 | RFCs 106, 108 and 109 | accept all three, with the changes above written in. All three are *Proposed*, so none can be built yet | accept only 108, and take the others later |
| Q3 | Delivery | three stages, each reviewed and landed; stage 1 first. If stage 2 or 3 is late, `0.101.0` ships without it | a `0.100.1` with the three buttons alone, then the rest. People get those sooner, for a second release's preparation and checks |

*"As recommended"* answers all three.

## §8: the check after the decision

Made on 2026-12-23, by walking each proposed fix as the person who will use it, on the running `0.100.0`. **The direction
holds. The proposal as written did not: ten corrections.**

**Three where the proposal was wrong:**

| | What the proposal said | What is true | Now |
|---|---|---|---|
| **V1** | §4's four fixes make *a verified backup restore* | **they would not have.** After a crash, `restore --force` leaves the old database's log beside the new file. `restore` reports success, the database is corrupt, and the server starts on it. With the old log removed first, the same restore is clean | RFC 106 B3, D3 |
| **V2** | *"Endpoints that applications call keep their protocol's error format"* | they have none for a request they cannot read: 422 or 415, in plain text, from token, revoke and introspect | RFC 108 C8 |
| **V3** | removing one field repairs *Sign out all other sessions* | it would work, and say nothing: the message is dropped on the way, as three others are. After the identity check, the person also lands on a page without the button | RFC 108 C3, C4 |

**Seven that it missed:**

| | Found | Now |
|---|---|---|
| **V4** | after the identity check, *Disable*, *Enable* and *Rotate secret* return to the list, not to the app's confirmation page | C1 |
| **V5** | *Rotate client secret* must not be offered for an app that has no secret; the core refuses it | C1 |
| **V6** | enabling an app does not bring back the sign-ins that disabling it ended | C1, stated on both pages |
| **V7** | *Enable* and *Disable* are fixed English on a translated page | C1 |
| **V8** | the 403 page tells an ordinary user that they are an auditor | C6 |
| **V9** | *"any refusal that is not about what the person typed"* is a matter of opinion, so the guard could be argued with | C9: any answer of 400 or above fails, and unreached pages are listed |
| **V10** | refusing damaged backups has a cost for a person whose only backup is damaged | RFC 106 D7: stated, with what they can do |

**Against the two principles, after the corrections:**
- *Clean, safe, robust:* V1 and V4 made it so. No confirmation or identity check is removed (RFC 108 R2).
- *Not confusing:* V3, V7 and V8 made it so. Each action now says what it did.
- **Not covered by this check:** the passkey sign-in button on an IP-address issuer, and the pages §2 lists. The guard and
  stage 1 answer them.

## §9: one question, answered: A

**Decided.** `@nabbisen`, 2026-12-23: *"Accepted as recommended. Verify carefully it matches my fundamental philosophy."* The text below is the question as it was put. The check is §10.

**An ordinary user signs in without having asked for a page.** Today they are refused: *"This account does not have access
to the admin panel."* sui-id's own pages send them there: *Back to sign-in* after a password reset, and the bare address.
A person who has just reset their password is told that their account has no access.

RFC 102's test holds this refusal on purpose, so it is not the architect's to change.

| | What happens | Effect |
|---|---|---|
| **A, recommended** | they are signed in and land on their own account page. Asking for an admin page is still refused, and still writes nothing | the same thing already happens to a person who signs in through an outside provider. An administrator still lands on the console. RFC 102 A7's text says *"an admin-only `next`"*, and stays true; one case of its test changes |
| B | still refused, with a link to sign in to their own account page | no rule changes. The person signs in twice, and is still told first that they have no access |

Stage 1 does not wait for it.

## §10: the check of A, on a working prototype

**A matches both principles, if it is built whole.** I built it in a throwaway copy and walked it beside `0.100.0`, as an
ordinary user, an ordinary user with a second factor, and an administrator with one.

| A person | `0.100.0` | The prototype |
|---|---|---|
| ordinary, opens the bare address and signs in | refused | their own account page |
| ordinary, follows *Back to sign-in* | refused | their own account page |
| ordinary, with a second factor | refused | asked for the code, then their own account page |
| ordinary, already signed in, opens the bare address or the sign-in page | a 403 that calls them an auditor | their own account page |
| ordinary, asks for `/admin` | refused, no session | **the same** |
| administrator, with a second factor | the console | **the same** |

**Four things that §9 did not say, and that a small change would have got wrong:**

1. **Several endings, not one.** The code and passkey steps choose their own destination, and it is always the console. By
   reading: changing only the password step would sign in a person with a second factor and then show them a 403.
2. **The bare address leads through `/admin`.** Once a signed-out person returns to the page they opened (C5), it would
   count as asking for the console, and A would do nothing there.
3. **The words.** The page says *"Use an administrator or auditor account"* to the people A lets in. It also says so after a
   sign-out, and after a wrong password by a person signing in to their own page. The last two were measured, and
   **the prototype still has them**: they need work of their own.
4. **A person who does ask for `/admin` needs a way out.** The refusal gets a link to their own account.

**Clean, safe, robust.** Nothing new can be reached: the same sign-in, with `next=/me/security/overview`, already works in
`0.100.0`, for a directory's users too. One rule for *home* replaces a console default written in five places. The refusal
for admin pages is untouched, and still comes before any write.

**Not confusing.** A person who has just reset their password is no longer told that their account has no access.

**Not walked:** passkey sign-in, a directory, and an auditor. RFC 108 R10 asks for a test of each.

**The existing tests, against the prototype.** The first version sent people through `/`. Of the 1058 end-to-end tests, 9
failed: two hold the refusal that A changes, and **seven hold accepted behaviour**, that a sign-in goes straight to the
console. So the design was wrong, not the tests. The second version chooses the home directly. I ran the 167 tests of the
sign-in groups on it, which include all nine, and **only the two fail**, both on the empty destination:

- `r102_stage2::r102_a7_non_admin_to_an_admin_destination_writes_nothing`
- `r102_stage4::r102_a7_non_admin_through_the_directory_to_admin_writes_nothing`

§9 said that one case would change. It is two: the password's and the directory's.

The prototype is [kept as evidence](evidence-0.101.0/README.md). It is a sketch, not a design to copy.
