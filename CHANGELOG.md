# Changelog

All notable changes to sui-id will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.100.0] — 2026-12-22

**Added:** two warnings about losing two-factor authentication. **Changed:** a shorter setup wizard; the
operator's guide, split further. **Removed:** two wizard steps. **Fixed:** silent confirmations, wrong-language
pages, ten dead metrics, SMTP-off mail. **Security:** two-factor authentication for the admin console; a
bounded SMTP session.

### Added

- **Removing your last two-factor authentication method warns you first, if you hold an admin or auditor
  role**: disabling it, or deleting your only passkey, would close the admin console to you again until you
  set one up. The removal itself is never refused (RFC 155 D4).
- **Promoting an account into Admin or Auditor without two-factor authentication says so on the confirmation
  screen**, since the admin console stays closed to it until it sets one up itself (RFC 155 D8).

### Changed

- **The setup wizard asks only for the administrator account** (welcome → admin → done; was five steps,
  welcome → admin → default language → password breach check → done). The done page, and `sui-id setup`'s
  printout, name *Server default language* and *Password breach check* and say where to set them: *System →
  General* and *Sign-in → Sign-in settings*, once two-factor authentication is set up.
- **The setup wizard's done page sends the new administrator to set up two-factor authentication**, at
  `/me/security/overview`, rather than to the admin console directly. The console stays closed to an account
  with none, and the new administrator does not have one yet (RFC 155 D2).
- **The dashboard's warning about accounts with no two-factor authentication now counts auditors too**, not
  just administrators: "N administrator or auditor account(s) without two-factor authentication" (RFC 155 D8).
- **The operator's guide is seventeen pages, one task each**, under *Guides → Operators reference*, and its
  version-specific upgrade notes moved to the upgrade guide. A link to a section of `guides/operators.html` now
  opens the index page, which links to each task's page.

### Removed

- **The setup wizard's default-language and password-breach-check steps**, and the first-run window that gated
  them. `/setup/lang` and `/setup/hibp` are now unconditional redirects to the admin console pages that own
  those settings.
- **RFC 103 D6's own two-factor-authentication check on issuing a recovery link**, and its two refusal
  strings. The admin console's door now holds the same requirement for every administrator command (see
  [RFC 155](rfcs/accepted/155-every-console-account-holds-a-second-factor.md) D2).

### Fixed

- **The "sign out this session," "sign out all other sessions," and "disable authenticator app" confirmations
  now actually appear**, instead of submitting at once with no dialog shown in a real browser. The server's
  Content-Security-Policy blocks an inline `onsubmit` attribute the same way it blocks an inline `<script>`
  block, since each was added, at `0.47.0`.
- **The consent page, and the choose-account page `prompt=select_account` shows, followed the server's
  default language instead of the sign-in page's own order of account, browser, then server default.** The
  consent page had this since `0.39.0`, the choose-account page since `0.96.0`.
- **Most error pages were shown in Japanese, whatever the person's own language and whatever the server's
  default.** Since `0.40.0`, they now follow the same order every other page does: the account's own, then one
  chosen earlier in this browser, then the browser's own, then the server default.
- **Ten `/metrics` counters and gauges published without ever updating**, since `0.76.0`: nothing ever called
  them, so each read `0` no matter what happened. See the
  [monitoring guide](docs/src/guides/operators/monitoring.md) for which, and what each counts now.
- **The admin console's dashboard showed `0` active sessions, always, since `0.36.0`** — its query named a
  column the sessions table never had. It now counts sessions that are not revoked, expired, or idle past the
  idle timeout.
- **With outgoing mail not set up, a message is refused instead of queued**, and *Change email* is not
  offered.
- **The admin console and the setup wizard check that a new account's email address is shaped like one**,
  before it is written.
- **A breached password's refusal is now in the page's own language, and in the same words, wherever a
  password is set.**

### Security

- **An account that holds an admin or auditor role, and has no two-factor authentication, can no longer use
  the admin console.** Sign-in still succeeds, but every console page and command — local, directory, and
  federated alike — refuses until the account sets one up, landing it on its own account page instead (RFC
  155 D1/D2/D5).
- **Each SMTP session — for a send, or for the settings page's connection test — is bounded to 30 seconds.**
  A queued send that reaches the bound fails, and the outbox retries it the same as any other failed send.

---

## Older releases

| Version series | File |
|---|---|
| 0.90 to 0.99 | [docs/changelog/v0.90-v0.99.md](docs/changelog/v0.90-v0.99.md) |
| 0.80 to 0.89 | [docs/changelog/v0.80-v0.89.md](docs/changelog/v0.80-v0.89.md) |
| 0.70 to 0.79 | [docs/changelog/v0.70-v0.79.md](docs/changelog/v0.70-v0.79.md) |
| 0.60 to 0.69 | [docs/changelog/v0.60-v0.69.md](docs/changelog/v0.60-v0.69.md) |
| 0.50 to 0.59 | [docs/changelog/v0.50-v0.59.md](docs/changelog/v0.50-v0.59.md) |
| 0.40 to 0.49 | [docs/changelog/v0.40-v0.49.md](docs/changelog/v0.40-v0.49.md) |
| 0.30 to 0.39 | [docs/changelog/v0.30-v0.39.md](docs/changelog/v0.30-v0.39.md) |
| 0.20 to 0.29 | [docs/changelog/v0.20-v0.29.md](docs/changelog/v0.20-v0.29.md) |
| 0.10 to 0.19 | [docs/changelog/v0.10-v0.19.md](docs/changelog/v0.10-v0.19.md) |
| 0.1 to 0.9 | [docs/changelog/v0.1-v0.9.md](docs/changelog/v0.1-v0.9.md) |

[Unreleased]: https://github.com/nabbisen/sui-id/compare/0.100.0...HEAD
[0.100.0]: https://github.com/nabbisen/sui-id/compare/0.99.0...0.100.0
