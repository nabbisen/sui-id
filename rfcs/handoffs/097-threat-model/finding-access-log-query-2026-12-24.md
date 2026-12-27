# Held finding: the access log records whole URLs

**Written.** 2026-12-24, by the architect. **For** the implementation role, **with `0.101.0` stage 3, as its own commit** after commit 1. **Held outside git** until the release: SECURITY.md.

**What.** With `access_log = true` **and** a filter that shows `tower_http` at debug (`debug`, or `tower_http=debug`), `TraceLayer`'s span writes the request's whole URI, query included. Measured on
`0.100.0`'s code: `GET /setup?token=TESTTOKEN123` puts the token on five lines or more. The same applies to any secret in a query, such as the `code` and `state` on a federated sign-in's callback (read, not run).
**Not in the default configuration:** neither setting is on, and the default filter shows nothing of it.
**Rating.** Low. Who gains: somebody who can read the log of a server whose operator turned both on. A setup token dies with the first setup; a `code` is used once and at once.
**It contradicts** `router.rs`'s own comment (*"No secret value reaches any log sink through this layer"*) and `logging-and-audit.md` (the setup token is not written through the log).

**The change.** Give `TraceLayer` a span of its own that holds the method, the path and the version, never the query. Two tests look for `uri=` (`r103_stage1`, `r103_stage4`) and change with it.
**Tests.** With the layer on and at debug, a request whose query holds a marker: no line holds it, **and** the layer's own line is present. **Mutation:** the default span put back.
**Commit text, mechanism only:** *"access log: the request span records the path"*. Nothing about tokens or secrets in the commit, the CHANGELOG or a branch name.
**The return:** `.git-exclude/review-requests/0.101.0-held-access-log-query-<date>.md`.
