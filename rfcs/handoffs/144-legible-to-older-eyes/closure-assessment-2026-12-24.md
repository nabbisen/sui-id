# RFC 144: closure, assessed 2026-12-24

**Written.** By the architect, on `main` at `d67299ba`. The architect wrote the RFC, so this is not independent.
**Outcome.** RFC 144 stays in `accepted/`. A browser found two conditions unmet, and the tests could not see either. The repair is [closure repairs](0.101.0-closure-repairs-2026-12-24.md), parts A and C.

**How.** Headless Chromium against a local development server and a fresh first run. It measured each piece of text against the background it really sits on, and the size of each control: 59 pages and states, each in light and dark, with
and without *more contrast*; 11,228 measurements of text in all. [The script](evidence-0.101.0/measure-pages.mjs) is kept. Pages it did not open: an outside provider's, the authenticator step at sign-in, and the notices after a change.

| Condition | On `main` | Holds |
|---|---|---|
| Every pair clears 7:1 | **6.87:1** for the links in *Getting started* and *Recent important events*, dark mode. By calculation **6.90:1** for a link in a warning, dark mode. All other measured text passes | **no** |
| The gate covers what components compose | it reads one rule at a time. A link takes its colour from one rule and its background from another, so the pair is never formed | **in part** |
| Control borders and the focus ring clear 3:1 | yes, measured. The test checks the colour's value, not that a field uses it: fields drawn with the faint divider pass all 81 tests | yes; its test in part |
| The type scale is in `rem` | caught when reverted | yes |
| Controls clear 44×44 | **no:** the account menu 41.6 high; the account page's tabs 43.6; the dashboard's range tabs 41.6; the setup page's language buttons 32.4; *Getting started* 25.6; three checkboxes with their labels 22.4 to 25.6. The test checks a height only where a rule states one | **no** |
| `prefers-contrast` is honoured, by the same gate as reduced motion | both caught when removed | yes |
| No `placeholder` | none on any page; caught when added | yes |
| The account menu on every page with the navigation | yes, on every page opened; the type has no state without it | yes |

**Two readings, recorded.** Links on a line of their own (*← Back to users*, *Learn more*) are text links, not the buttons, form controls and menu items §4 lists, and are not counted. The items inside the open account menu have no border of their own: their words
identify them, which WCAG 1.4.11 accepts.
