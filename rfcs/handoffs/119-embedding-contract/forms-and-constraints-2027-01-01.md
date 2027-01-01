# The forms an embeddable sui-id can take, and what constrains each

**Written.** 2027-01-01, by the architect, on `@nabbisen`'s answer to [the plan](../009-sql-backends/completion-schedule-2027-01-01.md): *"There are several ways to achieve
"modularization." There is probably no perfect method, so it's best to clarify the constraints when considering it."*
**What it is.** The comparison that was missing. **It chooses nothing.** The form is decided once RFC 009 is complete, as the owner advised: *"Once RFC 009 is completed, it is a good idea to
carefully design and solidify the implementation policy."*

## §1: what existed before this, and what did not

| Question | State |
|---|---|
| What must a host promise? | answered and accepted: RFC 119, its duties H1 to H8 |
| What does a host write to set sui-id up? | designed on 2026-11-26: the [host setup design](host-setup-design-2026-11-26.md) |
| **In which form does a host receive sui-id?** | **never compared.** The setup design assumed one form without saying so: a Rust library, in which the host writes its own pages. Neither RFC 119 nor the setup design mentions middleware |
| How is it built, in what order, tested how? | not written |

So there were designs, and no implementation policy. The missing comparison is also a reason why no release could be named honestly.

## §2: the forms

| Form | What a host gets | What restricts it | What sui-id still guarantees |
|---|---|---|---|
| **A. A library.** The host writes the pages and calls sui-id | full freedom over its own pages | Rust, and the tokio runtime. Any web server. The most work for the host | the least: the host handles every request, so the most duties are the host's |
| **B. Middleware, or a part mounted in the host's web server.** sui-id serves its own pages under a path, and tells the host who is signed in | the least work: tested pages, cookies and protection against forged requests come with it | **the web server.** Today's code is for axum. Others need an adapter each. The pages look like sui-id | the most, because sui-id still handles its own requests |
| **C. Through the storage.** The host and sui-id share a database, and the host reads from it who is signed in | no web server is involved | the database must be one sui-id supports. **Reading and writing differ:** reading could be offered through a small library; writing past sui-id leaves no audit record | reading: whatever the small library checks. Direct SQL: nothing |
| **D. A separate program beside the host**, through OpenID Connect | any language; separate failures | one more program to run, which is what an embedder wants to avoid | everything. **It exists today** |

They are not exclusive. B can be built on A: one core, and a thin adapter for each web server. C can be the storage under either.

## §3: constraints that hold for every form

1. **No way to write without an audit record** (RFC 094; the setup design, §0).
2. **sui-id owns its transactions** (RFC 119, D3).
3. **What would fail silently is not left to the host** (RFC 119, D4).
4. **sui-id's own server uses the same interface as any host** (RFC 119, D5).
5. **An embedded audit log proves nothing against the host itself** (RFC 119, question 2). The documentation says so.
6. Not a plug-in loaded at run time, and not an interface for other languages (RFC 119, D6). Another language uses form D.

## §4: measured on `0.102.0`

| Fact | Result | What it means |
|---|---|---|
| Mounting today's server under another application's path, `/auth` | the sign-in page loads. **Its form posts to `/admin/login`, and its script is `/static/theme-init.js`: the host answers 404 to both.** `/auth/admin` redirects to `/admin/login`, also 404 | form B needs every address, redirect and cookie path to know its base. **Multi-tenancy needs the same work** for `/tenants/…` (539 addresses, in 61 files) |
| How far axum reaches | 57 files of the server; not the core or the store | an adapter for another web server is possible only after the pages' logic leaves the handlers |
| Commands and queries a host may call | none marked as such: the server reaches straight into the store 607 times | `0.104.0` and `0.105.0` close this, for every form |

**What this changed in the plan:** the addresses learn their base in `0.111.0`, with the module, and multi-tenancy then reuses that in `0.114.0`.

## §5: how the form is decided

**Criteria, in order:**
1. how many of the duties H1 to H8 disappear, because sui-id does them itself;
2. how much a host developer must write before the first person signs in, and how many ways there are to get it wrong;
3. which web servers, databases and runtimes are shut out, and how many real hosts that concerns;
4. what it costs to keep: the number of adapters, and how tightly a host is tied to sui-id's versions of its libraries.

**The steps, each with a result that can be looked at:**

| Step | Result | When |
|---|---|---|
| 1 | every security behaviour in the web layer, listed, with where it belongs in each form | in the design for `0.104.0`, before `0.103.0` ships |
| 2 | one small host application written against prototypes of A, B and C, each measured by §5's criteria. At least two web servers for B | while `0.108.0` to `0.110.0` are built |
| 3 | the experience of writing these, and the questions for the app team that offered to test a draft | the same |
| 4 | **the implementation policy and the module's RFC**, for the owner's acceptance | **directly after `0.110.0` ships, when RFC 009 is complete.** `0.111.0` starts when it is accepted |

**The architect's expectation, to be tested and not assumed:** a core library (A) with a mountable part for axum (B) on top, and C only for reading. Peisear, the one known candidate host, uses axum and has its
own pages, so it would need A.

`0.111.0` to `0.113.0` keep their place and their purpose. **What each of them contains is settled by step 4.**
