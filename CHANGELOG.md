# Changelog

All notable changes to sui-id will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **An administrator or auditor account with no second factor can no longer use the admin console.** Sign-in
  still succeeds, but every console page and command — local, directory, and federated accounts alike —
  refuses until the account sets one up, landing it on its own account page instead (RFC 155 D1/D2/D5).

### Added

- **Removing your last remaining second factor warns you first, if you hold an admin or auditor role**:
  disabling it, or deleting your only passkey, would close the console to you again until you set one up.
  The removal itself is never refused (RFC 155 D4).
- **Promoting an account into Admin or Auditor without a second factor says so on the confirmation screen**,
  since the console stays closed to it until it sets one up itself (RFC 155 D8).

### Changed

- **The setup wizard asks only for the administrator account** (welcome → admin → done; was five steps,
  welcome → admin → default language → password breach check → done). The done page, and `sui-id setup`'s
  printout, name *Server default language* and *Password breach check* and say where to set them: *System →
  General* and *Sign-in → Sign-in settings*, once two-factor authentication is set up.
- **The setup wizard's done page sends the new administrator to set up two-factor authentication**, at
  `/me/security/overview`, not to the admin console directly — the console stays closed to a console account
  with no factor (RFC 155 D2), and the wizard's administrator never has it yet.
- **The dashboard's no-second-factor warning now counts auditors too**, not just administrators: "N
  administrator or auditor account(s) without two-factor authentication" (RFC 155 D8).
- **The operator's guide is seventeen pages, one task each**, under *Guides → Operators reference*, and its
  version-specific upgrade notes moved to the upgrade guide. A link to a section of `guides/operators.html` now
  opens the index page, which links to each task's page.

### Removed

- **The setup wizard's default-language and password-breach-check steps**, and the first-run window that gated
  them. `/setup/lang` and `/setup/hibp` are now unconditional redirects to the console pages that own those
  settings.
- **RFC 103 D6's own second-factor check on issuing a recovery link**, and its two refusal strings — the
  console door now holds the same requirement for every administrator command (RFC 155 D2), before an
  administrator command can run at all.

### Fixed

- **The "sign out this session" / "sign out all other sessions" confirmations, and the "disable authenticator
  app" confirmation, now actually appear.** The server's Content-Security-Policy (`script-src 'self'`, no
  `'unsafe-inline'`) blocks an inline `onsubmit` attribute the same way it blocks an inline `<script>` block.
  Ever since the policy first shipped, these forms submitted at once, with no confirmation dialog shown in a
  real browser.
- **The consent page, and the choose-account page that `prompt=select_account` shows, were shown in the
  server's default language, whatever the person's own.** They read the server default directly, instead of
  following the order the sign-in page follows: the account's own language, then a language chosen earlier in
  this browser, then the browser's preferred languages, then the server default. The consent page had this
  since `0.39.0`, and the choose-account page since `0.96.0`. Anyone whose language differs from the server
  default saw these two pages in the wrong language, partway through a sign-in that was otherwise in theirs.
- **Most error pages were shown in Japanese, whatever the person's own language and whatever the server's
  default.** They now follow the same order every other page follows: the account's own language, then a
  language chosen earlier in this browser, then the browser's preferred languages, then the server default.
  Since `0.40.0`.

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

[Unreleased]: https://github.com/nabbisen/sui-id/compare/0.99.0...HEAD
