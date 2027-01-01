# The plan: storage, the embeddable module, multi-tenancy, and every other open RFC

**Written.** 2027-01-01, by the architect. **Revised the same day**, on `@nabbisen`'s answer to its first version.
**Status.** **Accepted 2027-01-01**, with §8's six decisions. `@nabbisen`: *"Authorized."*, on the architect's question *"Do you accept this plan with all six recommendations, including lifting the
feature freeze for the work it names?"* The order is the owner's own: *"Storage, providing embeddable modules, and multi-tenancy."*
**Amended the same day**, on the owner's advice about the module: its form is decided when RFC 009 is complete, and not before (§6, D-E). The [forms and their constraints](../119-embedding-contract/forms-and-constraints-2027-01-01.md) are written
down now.
**Amended 2027-01-02**, with the accepted [store design](store-interface-design-2027-01-01.md): `0.104.0` converts the whole store, and `0.105.0` makes it private; the tenant's type arrives in `0.107.0`. No release moves.

**What it replaces.** §4's Phase B table in the [three-themes plan](three-themes-plan-2026-11-28.md), which put tenancy before PostgreSQL and the
embeddable module *later*. That plan's requirements R1 to R5 and corrections C1 to C5 stay.
**No dates.** The ROADMAP's rule is *No dated windows*. This plan gives every item a release, and names what opens and closes it.

## §1: why these were left out, and what prevents it

### What happened, from the records

| When | What the owner said | What the architect did |
|---|---|---|
| 2026-09-25 | *"However, "Embeddable" is relatively prioritized and should be scheduled with quite concrete release timing."* | proposed `0.80.0` to `0.82.0`. **All three shipped with other content**, and the table still named them |
| 2026-11-01 | *"Have they been planned (or already released) ? I care about whether they are properly controlled under the real schedule"* | admitted it, and replaced the three releases by the word *unscheduled*, waiting for an exception from the freeze |
| 2026-11-28 | *"About our project schedule, how is it going about the below ?"*, on tenancy, embedding and storage | planned storage and tenancy. Embedding became *later*. The plan was authorized |
| 2026-12-01 | — | wrote in `0.97.0`'s scope that the design work had not started, and called it *"the architect's lapse"*. It then stopped again on 2026-12-02 |
| 2026-12-16 | — | tidied the ROADMAP. **The sentence that embedding is prioritized went to the history file**, and no longer stood in the ROADMAP |
| 2026-12-23, 12-27 | — | two release scopes disposed of storage and tenancy in one table row each: *"continues beside this"*, which was untrue, and *"the order stands"* |
| 2027-01-01 | asked again | this plan |

### Why

1. **Releases were filled from what had just been found, and not from the priorities.** Reviews and audits always find more. Each finding was real. With RFCs that stood lower in the owner's order, they filled six releases.
2. **The feature freeze was treated as an answer.** It conflicts with the priorities, and weighing the two is not the architect's to do alone. The architect recorded the conflict, and did not put it forward as a decision with its cost.
3. **The next step was the architect's own design work, and nothing waited for it visibly.** No release was held up, so nobody saw that it had stopped.
4. **"Later", "unscheduled" and "the order stands" were allowed as states of a priority.** They look like control, and they are not.
5. **Admitting the lapse changed nothing.** It was admitted on 2026-11-01 and on 2026-12-01. Both times only the text was corrected, and not the way releases are planned.

### What prevents it

| # | Measure | Which cause it removes |
|---|---|---|
| **P1** | **The ROADMAP opens with the owner's priorities**: their order, the owner's own words, and for each the next release, what it waits for and whose turn it is. Only the owner changes the order or removes a row. No tidying moves it | 4 |
| **P2** | **Every release carries a stage of the first unfinished priority.** If one cannot, its scope asks the owner for that exception first, with the cost. Findings never displace it. Patch releases are free of this rule | 1, 2 |
| **P3** | **Each design has a release it must precede** (§6). If it is late, that release's scope says so in its first paragraph | 3 |
| **P4** | **A check that refuses to publish**, below | 5: it does not depend on the architect remembering |
| **P5** | No record says that work *continues* without naming what was added since the last release | 4 |

**P4, designed by the owner's rule of 2026-12-31** (a mechanical check needs a purpose, a target and a trigger):
- **Purpose:** a release cannot go out while a priority's planned release passes silently.
- **Target:** the table of P1. Publishing is refused if a row names no release, or if an unfinished row names the release being published or an earlier one.
- **Trigger:** the preparation of a release, and the publishing workflow. It is not run on a schedule.
- **Its own test:** a row that says *later* must fail, and so must a row whose release has passed.
- **Would it have helped?** By reading, not by running: it would have stopped `0.81.0`, which the plan of 2026-09-25 gave to the store boundary, and the plan of 2026-11-28, which named cycles and no releases.
- It is built in `0.103.0`, beside the approved check of dependencies.

## §2: what "complete" means

| Priority | Gap in the records | Proposed |
|---|---|---|
| **1. Storage**, RFC 009 | its title names MariaDB/MySQL, its closure prerequisites only PostgreSQL | closed when PostgreSQL **and** MariaDB are supported on the same terms as SQLite. MySQL: §8 |
| **2. The embeddable module**, RFC 119 | RFC 119 is the contract and ships no code. **The RFC for the module itself was never written.** RFC 119 speaks of *authentication*, and the owner asks for *"an embeddable authentication and authorization module"* | the module's RFC is written. Closed when another application can sign people in, manage them and ask what they may do, **through the one public interface that sui-id's own server also uses** |
| **3. Multi-tenancy**, RFC 025 | it has no closure prerequisites | closed when a second tenant can be created, used, suspended and removed; isolation is proved for every store operation; and a server with one tenant shows nothing of it |

### What "authorization" means for the module

Measured: sui-id knows three fixed roles, `admin`, `auditor` and `user`, and every app is open to every person. That is not enough for a host application. Proposed, in three parts:

| Part | What a host gets | Where |
|---|---|---|
| **Who may manage people** | sui-id decides it, with its own administrators and a fresh proof of identity, as accepted on 2026-11-26 | the first version |
| **What a person may do in the host** | the host names its own roles, for example *editor*. An administrator gives them to people, each change is audited, and the module answers *"which roles does this person have?"*. **What a role permits stays in the host**, which alone knows its own objects | the first version. **New**: no RFC has it yet |
| **Authorization for other applications** (OAuth and OpenID Connect served from inside the host) | the same surface as the separate server, tested by the same suite | the second version, deferred on 2026-11-26: *"Later - accepted. However, should be recorded and controlled on schedule."* It now has a release |

## §3: how large it is, measured on `0.102.0`

| What must change | Size |
|---|---|
| Places in the store that run SQL | 529, in 40 files. A simpler search, run on both, finds 429 at `0.94.0` and 528 at `0.102.0`: **waiting makes this larger** |
| Commands that write with an audit record | 87 |
| Tables; `CHECK`s; foreign keys; partial indexes | 34; 92; 31; 12 |
| **References from the server straight into the store, past any module** | 607, in 53 files; 210 of them name the repositories. **On 2026-11-26 the same kind of search found 161** |
| The server's web layer, which must use the module as any other host would | 129 routes; about 29,000 lines in 68 files |
| Addresses written out as text, each of which must become tenant-aware | 539, in 61 files |
| Test files that run their own SQL | 171, with 776 places |

These are text searches, so they give sizes, not an inventory. Each design makes its own, line by line.
**The nearest comparison** is the conversion of every write to an audited command: one piece of work, and five releases, `0.84.0` to `0.88.0`.

## §4: the releases

**Every release is complete for its users:** nothing half-built can be reached, and each can be run for as long as somebody likes.

| Release | What is built | What people notice | It is finished when |
|---|---|---|---|
| **`0.103.0`** | its own scope, which waits for the owner; the check P4; the small RFCs 111, 113 and 141 close (§7) | that scope | — |
| | **Priority 1: storage** | | |
| **`0.104.0`** | the store's new interface, part 1: **the whole store** names no database driver, and opening it takes the guard against a key rotation or a restore | two counts on the dashboard become right | one directory of production code names the driver, and a check holds it |
| **`0.105.0`** | part 2: **the repositories become private**, so that neither the server nor a host can write without an audit record | nothing | the list is empty. An outside program that names a repository does not compile |
| **`0.106.0`** | every table gets the prefix `sui_id_`, which a host's database needs. Separate read connections, if the measurements support them | only people who run their own SQL: the release note lists the names | the constraints before and after are compared by program |
| **`0.107.0`** | the database becomes ready for tenants: every operation takes a tenant by type, a tenant on every row that belongs to one, references that cannot cross tenants, and sealed values that record their tenant, key and format. Everything existing becomes the one default tenant | a longer upgrade, measured beforehand | the constraint proof. Every sealed value opens after the upgrade |
| **`0.108.0`** | PostgreSQL inside the store. **Not compiled into the released program** | nothing | the eleven guarantees pass on SQLite and PostgreSQL, in CI |
| **`0.109.0`** | its operator's side: `[storage]`, setup, backup, key rotation, the guide, and a command that moves a SQLite server to it | **PostgreSQL can be used.** SQLite stays the default | a moved server signs the same people in |
| **`0.110.0`** | MariaDB, and MySQL as §8 says | **MariaDB can be used** | the same suite passes. **RFC 009 closes** |
| | **Priority 2: the embeddable module.** The place and purpose of these three are fixed. What each contains is provisional until its form is decided | | |
| **`0.111.0`** | the module, part 1, **for the person**: sign-in, second factors, sessions, recovery, the own account. Protection against forged requests, cookies and the handling of the client's address move from the web layer into it. Every address learns its base, so that sui-id can live under a host's path. sui-id's server uses only it for these pages | nothing | the server's pages for a person name neither the store nor the core behind the module |
| **`0.112.0`** | part 2, **for the administrator and the operator**: managing people, the host's own roles, the audit log, mail and background work, backup, and one call that opens it all with every choice named | the console can show and give roles that a host has named. Without a host: nothing | the same holds for the whole server, except its OAuth and OpenID Connect endpoints, which version 2 moves |
| **`0.113.0`** | part 3, **provided**: the public crate, the guide for host developers, a worked example in an application with its own pages, the suite that a host runs against its own integration, and the threat model's new boundary | **another application can embed sui-id.** The README's *"or a library to embed in your own application"* leaves the list of things not offered | the example passes the suite, and a host that omits a duty fails it or does not compile. **RFC 119 closes** |
| | **Priority 3: multi-tenancy** | | |
| **`0.114.0`** | the running server and the module learn tenants: addresses (on `0.111.0`'s base), issuer, signing keys, cookies, limits, settings, mail, audit chains | nothing: every address and token of an existing server stays the same | a recorded set of responses is unchanged. Two tenants work in the tests |
| **`0.115.0`** | the commands to create, list, suspend and remove a tenant; the console names it when there is more than one; the guide | **several tenants can be used.** With one, nothing | isolation is proved for every operation, from a generated list. **RFC 025 closes** |
| | **After the three** | | |
| **`0.116.0`** | the module, version 2: OAuth and OpenID Connect from inside a host | a host can be the sign-in service for other apps | the separate server's suite passes against an embedded one |
| **`0.117.0`** | sign-in with a passkey alone (RFC 145); an app's logo (RFC 140, stage 2); the remaining review findings | each of these | RFCs 140 and 145 close |
| **`0.118.0`** | readiness: the threat model's last part (RFC 097), the page contract (RFC 114), and hardening (RFC 099) | — | the real-environment trial may start. **After it: RFC 146** |

## §5: why this order works, and what changed in it

- **The owner's order is followed as given**, with all of storage before the module.
- **Tenancy comes last, and nobody pays for that later.** The earlier plan put tenancy before PostgreSQL for one reason: no PostgreSQL server should have to be migrated to tenants.
  The order now keeps that by **moving only the database's preparation forward, to `0.107.0`**. So neither a PostgreSQL server nor a host with an embedded sui-id ever goes through that upgrade.
- **The module's hardest precondition is part of storage.** Today anything that links the store can write to every table without an audit record (the
  [host setup design](../119-embedding-contract/host-setup-design-2026-11-26.md), §0). Storage changes those calls anyway. Doing it there changes them once.
- **The module after the databases:** its public interface names the databases a host may choose. It then names them once.
- **Version 2 after tenancy:** serving OpenID Connect under a host's address and under a tenant's address is the same work on the same links.
- **Passkey sign-in before the trial:** the trial should examine the sign-in that people will use.
- **An app team has offered to test a draft of the contract** against its own application. The design for `0.111.0` goes to it first, if the owner agrees to that letter.

**Going back.** `0.106.0`, `0.107.0` and any other release with a migration can be left only by restoring a backup, as today. Their notes say so first.

## §6: the designs, by the architect, and the release each must precede

| Design | Contents | Accepted before this ships |
|---|---|---|
| **D-S** | the last three driver measurements; RFC 009's amendment on drivers and closing; the store's interface, with the inventory; **RFC 119's list of every security behaviour in the web layer** (its D7), because it decides what the store may expose | `0.103.0` |
| **D-T1** | the schema with tenants; the format of sealed values; how long the upgrade and a key rotation take, **measured first**; RFC 025's closure amendment | `0.105.0` |
| **D-P** | the eleven guarantees on PostgreSQL; then its configuration, backup and moving command, each walked through as an operator | `0.106.0` |
| **D-M** | MariaDB and MySQL measured against the same suite, including a commit that the server itself refuses, which the prototype could not show | `0.108.0` |
| **D-E** | **the module's RFC**: the interface, the three parts of authorization, and the conformance suite; RFC 119's amendment; each step followed as a host developer, as that host's operator, and as the person signing in. **First the form**: a library, middleware, or through the storage ([compared](../119-embedding-contract/forms-and-constraints-2027-01-01.md)), on prototypes made during `0.108.0` to `0.110.0` | **`0.111.0` starts.** The exception to the rule: it is decided directly after `0.110.0`, when RFC 009 is complete, by the owner's advice |
| **D-T2** | addresses, cookies, limits, settings and the commands, for the server and for a host | `0.112.0` |
| **D-E2** | version 2 of the contract | `0.114.0` |

**`0.103.0` does not hold storage back.** It is what the dev team builds while D-S is being finished. When D-S is accepted, stages of `0.103.0` that have not started and that let nobody in and lock nobody out move to `0.117.0`.

**What may come between:** a security fix, or a defect that lets somebody in or locks somebody out, as a patch release or as the first stage of the release being built. If a release proves too
large, it is split, and everything after it moves by one number. The order does not change, and the ROADMAP says why.

| What could still change the plan | Known at | Then |
|---|---|---|
| The driver measurements contradict the interface | D-S | it changes on paper, before any code |
| Sealing everything again takes too long on a large server | D-T1 | the upgrade is redesigned before `0.107.0` |
| CI becomes too slow: its longest job took 160 minutes for `0.102.0`, with one database | D-P | the other databases run the guarantees and the main journeys, not every test |
| MariaDB cannot meet one guarantee | D-M | it is refused by name, and RFC 009's closing goes back to the owner |
| A duty of the host can neither be built in nor tested | D-E | RFC 119's own rule: the documentation says that an embedding does not have that property |

## §7: every other open RFC

| RFC | What remains, checked 2027-01-01 | When |
|---|---|---|
| **111**, the RFC template | the template still lacks a field the gate requires. Small, and needed before the module's RFC is written from it | `0.103.0` |
| **113**, tests in their own files | done in the code: gate G21 refuses such a module, and its list of exceptions is empty. What remains: acceptance and the closing record | `0.103.0` |
| **141**, publishing without a stored password | built and used. crates.io shows *trusted publishing only* on all six crates. What remains: the owner's word that the old token is revoked, and the closing record | `0.103.0` |
| **097**, the threat model | its last part: how the boundaries combine, and failure and going back. **Each release that adds a boundary describes it itself**: `0.109.0`, `0.113.0`, `0.115.0`, `0.116.0` | `0.118.0` |
| **114**, the page contract | 15 places where the contract and the pages disagreed. Recounted first, because many pages have changed since | `0.118.0` |
| **145**, a passkey alone | designed and accepted, nothing built | `0.117.0` |
| **140**, an app's logo | stage 2 | `0.117.0` |
| **099**, hardening and the trial's rules | its design needs 097 | `0.118.0` |
| **146**, a proof for one-time codes | by the owner's decision of 2026-11-14 it follows the trial | after the trial |

The zero-knowledge theme of 2026-09-25 stays a watching brief, as agreed that day. The ROADMAP's register of deferred decisions is unchanged, except that the embeddable module and its version 2 leave it, because they now have releases.

## §8: the decisions, all accepted 2027-01-01

| # | Decision | Recommended | What it costs |
|---|---|---|---|
| 1 | the plan: releases, designs, and the other RFCs' places | accept it | — |
| 2 | the feature freeze | **it no longer applies to what this plan names, in the plan's order.** It stays for everything else. Each part still starts only when its design is accepted | production readiness is examined after `0.118.0`, and not before |
| 3 | the measures P1 to P5 | accept them | a release can be refused because of an unfinished priority. That is their purpose |
| 4 | the host's own roles in the module's first version | yes. Without them the module authenticates and hardly authorizes | part of `0.112.0` |
| 5 | MySQL beside MariaDB | tested with the same suite, and supported if it passes. Otherwise refused by name | one more database in CI |
| 6 | moving a server from SQLite to PostgreSQL | sui-id offers a command that checks the result. A hand-made copy can lose a constraint unnoticed | part of `0.109.0` |

Publishing the module's crate for the first time is asked separately, before `0.113.0`.

## §9: checked against both principles

- *"finally clean, safe and secure, and robust and sophisticated design"*: one interface for the server and for every host, one suite of guarantees for every database, no way to write without an
  audit record, and tenants kept apart by the database itself. Each claim is made only by the release that proves it.
- *"APIs and UI/UX for users not to be confused or misunderstand are also very important"*: a host developer who forgets a duty gets a compile error or a failing test, and not a silent hole. A small server never
  meets tenants or a database server. Nothing can be chosen before it can be backed up. Nobody's apps have to change.
