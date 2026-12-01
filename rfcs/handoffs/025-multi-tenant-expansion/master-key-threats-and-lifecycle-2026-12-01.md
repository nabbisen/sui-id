# The master key under tenancy: threats, and the long-term lifecycle

**Written.** 2026-12-01, by the architect, at `@nabbisen`'s request on RFC 025's refresh, question 3: *"Almost accepted.
However, consider in terms of thread modeling and also long-term management life cycle."*
**Measured at** `4297435`.
**Status.** A proposal. Nothing here is decided.

## §1: what the master key protects today

- **One key per deployment.** It is either `SUI_ID_MASTER_KEY` or one key file (`crates/sui-id/src/runtime/keyring.rs:1-11`).
- **A sentinel identifies it** (`crates/sui-id-store/src/master_key_check.rs`).
- **RFC 100 rotates it** in one Class-A transaction (K08), with a journal and a liveness lock. Rotation is refused when the
  key comes from the environment.
- **It seals 14 columns** with XChaCha20-Poly1305, each under its own AAD. Examples:
  - signing keys' private halves;
  - refresh tokens;
  - TOTP secrets and recovery codes;
  - passkeys;
  - the SMTP password;
  - the email outbox;
  - federation client secrets;
  - pending settings changes;
  - federated sign-in state.
- **It also keys four HMACs** for state carried in cookies and forms (consent, re-authentication, account choice).
- **An AAD names the column, not the tenant.** Three AADs include row identifiers (the federation tables); the rest are
  constants (for example `"sui-id/refresh_token/v1"`).

## §2: threats

**What each attacker gets.** One key for all tenants (**S**, the proposal) is compared with per-tenant keys held by the same
sui-id (**T**), and per-tenant keys held outside it, in a KMS (**K**).

| # | Threat | S | T | K |
|---|---|---|---|---|
| 1 | **The host is compromised.** The process memory, or its configuration and key files | every tenant | **every tenant**: the process holds every key | every tenant whose key the process can currently use, which is every active tenant |
| 2 | **A database copy leaks without its key** (a stolen snapshot, a replica) | nothing sealed | nothing sealed | nothing sealed |
| 3 | **A backup leaks.** Today a plain backup carries the key (`crates/sui-id-store/src/backup/ops.rs:7-21`) | every tenant, unless encrypted | every tenant, unless encrypted | only what the backup's keys cover, if the keys are not in it |
| 4 | **One tenant's key leaks**, as a file or through a careless export | — (there is one key: case 1 or 3) | **that tenant only** | that tenant only |
| 5 | **A sealed value is moved between tenants' rows.** A write bug, or a deliberate edit with database access | **opens**: the AAD does not name the tenant | refused: the other tenant's key does not open it | refused |
| 6 | **A tenant's administrator turns hostile** | no key access: keys are never on a web surface | the same | the same |
| 7 | **The operator, as an insider** | everything | everything | everything the KMS policy allows |

**What the table says:**
- **Against the threats that matter most (1, 3 and 7), per-tenant keys held by the same sui-id buy nothing.**
- They help against threat 4, which with one key does not exist as a separate threat, and against threat 5.
- **Threat 5 can be closed without per-tenant keys**, by naming the tenant in every AAD (§4, item 1).
- **Real protection against host compromise** needs keys the host cannot freely use (K). That is a different architecture:
  an external service, unwrapping on demand, with its own availability as a new way to fail. It is out of scope for T, and
  recorded (§5).

## §3: the lifecycle, over years

| Event | With one key (S) | What would make it better |
|---|---|---|
| **Create a tenant** | nothing to do | — |
| **Rotate the key** | K08 reseals **every tenant's rows in one transaction**, with sui-id stopped. Its length grows with the number of tenants | a key hierarchy (§5): rotation rewraps a few data keys, not every row |
| **Suspend a tenant** | no key action | — |
| **Remove a tenant** | its rows are deleted from the live database. **They remain in every backup taken before, readable with the key, until those backups are destroyed.** Destroying a key cannot help: every tenant shares it | true erasure ("crypto-shredding") needs the tenant's key **outside** the backups. A data key stored in the same database is copied into every backup with it, and erases nothing |
| **Move a tenant to another deployment** | export, reseal under the destination's key, import. Not designed today | a per-tenant data key, rewrapped under the destination's key |
| **Restore one tenant from a backup** | not possible: a backup is the whole database | needs per-tenant export; separate from keys |
| **Change the cipher, decades on** | every sealed value has one format, with no version, so a new cipher needs a single big-bang reseal | **each sealed value says which key and which format sealed it**, so old and new coexist and migrate row by row |

**What the table says:**
- **One key is right for T, and two of its costs grow with time.**
  - Rotation lengthens with tenants.
  - Removal cannot erase what backups hold.
- **Both are met later by one design, a key hierarchy (§5), if the values written from T onward record which key sealed
  them.** Without that record, the hierarchy needs another big-bang reseal of every row.

## §4: proposed for T, with one master key

1. **Every AAD names the tenant.** A value sealed for tenant A's row cannot be opened as tenant B's. That closes threat 5 by
   construction, with no new key.
2. **Every sealed value records the key and the format that sealed it**: a short, versioned prefix, written by one sealing
   function.
   - Today's values, which carry no prefix, read as the current key and format.
   - This is the one-time format change that lets a key hierarchy, per-tenant keys or a new cipher arrive later without
     another reseal of everything.
   - T's reshape migration rebuilds the tenant tables anyway, so it is the cheapest moment to do it.
3. **One registry of sealed columns**, from which K08 reseals and the key check samples. A new tenant table's sealed
   column then cannot be left out of rotation, because rotation reads the same list that sealing is declared in.
4. **Removing a tenant states the truth.** The command and the guide say: *"Removed from the live database. Backups taken
   before today still contain it, until they are destroyed."* R4 applies: nothing calls a removed tenant erased.
5. **Nothing calls tenants isolated at rest** while the key is shared (R4).

## §5: recorded for later, with its trigger

**A key hierarchy, and per-tenant keys:**
- The deployment key wraps one data key per tenant. Sealed values use their tenant's data key.
- **Rotation of the deployment key** rewraps the data keys only: seconds, not a reseal of every row.
- **A tenant's data key can be rotated alone.**
- **A tenant can be moved** by rewrapping its data key under the destination's key.
- **A tenant's key can later be held outside**, in a KMS of the tenant's or the operator's choosing (K). Only then can
  removal truly erase.

**Triggers.** Any one of these makes it worth an RFC:
- rotation takes too long with sui-id stopped;
- a tenant must be erasable from backups (a contract, or a regulation);
- a tenant must be movable between deployments;
- a tenant must hold its own key.

It is recorded in the ROADMAP's register of deferred decisions. §4's item 2 is what keeps it from needing a big-bang
migration when it comes.

## §6: the answer proposed for question 3

**One master key per deployment in T, with §4's five measures.** Per-tenant keys and the hierarchy are recorded (§5), with
their triggers, and are not built in T.
