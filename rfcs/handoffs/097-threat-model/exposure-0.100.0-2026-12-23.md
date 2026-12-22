# Outgoing mail: sui-id's exposure (fixed in `0.100.0`)

**Written.** 2026-12-23, by the architect.
**Status.** **Fixed in `0.100.0`**, published 2026-12-22 (UTC): the tag `0.100.0` at `9e1915c1`, publish run `51069106085`.
**`0.22.0` to `0.99.0` are affected, when outgoing mail is set up: upgrade.**
**Disclosure.**
- Held outside the repository under `.github/SECURITY.md` until the fix was published.
- `0.100.0`'s CHANGELOG *Security* entry and the fix commit (`a59db15b`) described the mechanism only.
- Published here after `0.100.0`, with the [finding and its dispatch](finding-smtp-session-unbounded-2026-12-14.md).
- No GitHub security advisory was opened. `.github/SECURITY.md` does not issue one by default.

## What it was

An SMTP session had no time limit. If the mail server accepted the connection and then stayed silent, or kept sending
without finishing, sui-id waited for as long as the connection stayed open.

| Release | What waited |
|---|---|
| `0.22.0` to `0.32.0` | the request that sent the mail, for example a password-reset request |
| `0.33.0` to `0.99.0` | **all outgoing mail**: one worker sends every queued message in turn, so one stalled session held up the rest until its connection closed or sui-id was restarted. After a restart, the same server could stall it again |
| `0.22.0` to `0.99.0` | the settings page's *Test connection* request |

- **Who could cause it:** the mail server, or someone on the network path to it who could keep a connection open. Not a
  remote caller without that position.
- **What it affected:** availability only. Password-reset links, address verification and change notices could stop
  arriving, and nothing was logged. No message, credential or account was exposed by it.
- **Rated Medium**: likelihood medium, impact medium.

## How it was found and measured

- Found 2026-12-14, by the architect, reading the `smtp` boundary for M5 stage 2 part 4. The code's comments promised a
  short time limit, and none existed.
- Measured then with one probe: a server that accepts and never writes. The session was still waiting after 20 seconds,
  when the probe ended.
- The release range was read from the tags, not run on each: outgoing mail first shipped in `0.22.0`, and the queue in
  `0.33.0`. The SMTP library's `0.9.3` and `0.15.2`, which `0.22.0` and `0.99.0` lock, set no time limit of their own.

## The fix

Each whole session, for a send or a connection test, is limited to 30 seconds. A queued send that reaches the limit
counts as a failed attempt, so the queue moves on and retries it later. Tests hold it against a silent server and
against one that keeps sending.

**If you cannot upgrade at once:** if mail stops, restart sui-id, and check the mail server it is set to use.
