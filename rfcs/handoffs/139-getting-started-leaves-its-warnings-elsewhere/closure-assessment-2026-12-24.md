# RFC 139: closure, assessed 2026-12-24

**Written.** By the architect, on `main` at `d67299ba`. The architect wrote the RFC, so this is not independent.
**Outcome.** RFC 139 stays in `accepted/`. Four of the five conditions hold. The page does end at a connected application, but two of its steps name things the console no longer has.
**The repair.** [Closure repairs](../144-legible-to-older-eyes/0.101.0-closure-repairs-2026-12-24.md), part D.

| Condition | On `main` | Holds |
|---|---|---|
| The maturity statement comes before the install command | `README.md:6` and `quick-start.md:3`, both above *Install* | yes |
| It exists in one place, and the others link to it | the FAQ's answer; both pointers link there | yes |
| Both Quick Starts carry the prerequisites | Rust 1.95, `rustup` and the build packages, in both; the prebuilt binary's one requirement is stated too | yes |
| No instruction writes to a path the reader does not own | the sample's own `./` paths are kept. The one system path is `sudo install … /usr/local/bin`, added with the prebuilt binary (RFC 143): it asks for the right it needs, so it does not end in a permission error, which is what D3 is about | yes, on that reading |
| The page ends at a connected application | *Register your first client* is there. It says *go to **Clients*** and *Under **Register a new client***. The menu says **Apps**, and the page is **Add an app**, behind a button of that name | **in part** |

**D5, the screenshots.** The setup picture shows five steps and `v0.80.0`; the text beside it lists three. The picture also tells the reader to have the setup token ready, and the text says there is nothing to type.
The console changed after the pictures were taken, and nothing asks for new ones.
