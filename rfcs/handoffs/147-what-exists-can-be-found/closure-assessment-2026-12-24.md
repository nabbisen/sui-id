# RFC 147: closure, assessed 2026-12-24

**Written.** By the architect, on `main` at `d67299ba`. The architect wrote the RFC, so this is not independent.
**Outcome.** RFC 147 stays in `accepted/` until three of its tests are widened ([closure repairs](../144-legible-to-older-eyes/0.101.0-closure-repairs-2026-12-24.md), part C). All five sections are built, and each named fix is caught when it is reverted. Three tests miss a near form of the same fault.

| Section | Reverted, and caught | Not caught |
|---|---|---|
| §1, visible labels | the words removed beside the icon; the old icon-only class back | a button holding only `"+"`, without the icon class |
| §2, empty pages | the next step removed on *Apps* | the same on *Users*: the test's exception is the whole file, because a second list in it has no next step |
| §3, a missing configuration | the bare error back in `Config::load`: the `setup` test fails | nothing. The other two tests go through `first_run.rs`, which calls the same message itself |
| §4, the template | 20 of the sample's 21 keys, each deleted in turn | `trusted_proxies`: the examples in its own comment satisfy the test |
| §5, the app form | the create form without the consent policy; `type="text"` for a URL | nothing |

**§4's title says more than its test.** It says the template names every key the configuration *accepts*. `[log] file` is accepted and is not in the template: the sample leaves it unset, so the test never asks for it.
The template's first lines also still name `sui-id --print-sample-config`, which RFC 148 replaced with `sui-id config sample`.
