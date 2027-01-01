# `0.103.0`: scope

**Status.** **Accepted 2027-01-02**, on a condition that the architect had to check. `@nabbisen`: *"Review each of them carefully, from good perspective of long-term developement and maintenance, and with my fundamental philosophy. If passed, accepted."* The check is §4.
**Why it stands here.** Its first stage changes how a release is published (RFC 141).

**In one sentence:** the dependencies are current and stay so, and who may be signed in is decided without exceptions.

Stages 2 and 3 repair things that are not fixed yet. By [SECURITY.md](../../../.github/SECURITY.md) their details stay out of this repository until the release that fixes them.

## §1: the stages

| Stage | Contents | State |
|---|---|---|
| **1. [Dependencies, and two checks at the publish](0.103.0-stage-1-dependencies-2027-01-02.md)** | each update on its own, tested on data made by `0.102.0`; the approved check of dependencies; the plan's check P4 | **dispatched 2027-01-02** |
| **2. Sessions** | a sign-in belongs to one person and can be ended. An administrator can sign one person out everywhere; a command on the host signs everybody out | the architect writes the dispatch |
| **3. Identity from another system** | directories and identity providers. Design first, and tested with a real directory server. If it needs longer, it becomes `0.103.1` | the architect designs |
| **4. Two answers to apps, the configuration check, and three sentences** | two answers that an app gets, by RFC 152 and the standard. A wrong value in the configuration is named, and the server does not start. Three sentences become true (§2) | after stage 2 |

RFCs 111, 113 and 141 close beside them.

## §2: what moved to `0.117.0`, and why

The [accepted plan](../009-sql-backends/completion-schedule-2027-01-01.md), §6: when the store's design is accepted, stages of this release that have not started, and that let nobody in and lock nobody out, move to `0.117.0`. The design was accepted today, before any stage had started. **The rule was applied row by row and not stage by stage.**
- **Moved:** the smaller corrections to answers for apps, and the corrections to what pages say.
- **Kept:** whatever decides who gets in, or who cannot.
- **Kept as an exception:** three sentences, in every language: on the consent page, after an administrator resets a second factor, and in the console about when an app keeps people signed in (D4). Only text changes. `@nabbisen`, 2027-01-02: *"Yes."*, on the architect's question *"May these three text corrections stay in `0.103.0`?"*

## §3: the decisions

| | Decision |
|---|---|
| D1 | the scope, in the order of §1 |
| D2 | signing out *everybody* is a command on the host, and not a button in the console |
| D3 | identity providers keep the one shared return address. What binds an answer to its provider is the answer's `iss`, as RFC 096's F2 says. **[RFC 096](../../done/096-upstream-oidc-federation-validation.md)'s address for each provider is not built**; it gets a dated amendment with stage 3 |
| D4 | apps added in the console keep their refresh token without asking for `offline_access`, as RFC 095 says for them. The console's sentence becomes true instead |
| D5 | a wrong value in the configuration stops the start. The upgrade guide first runs the **new** program's `config check`, while the old one still serves |
| D6 | `sui-id setup` checks a password against known breaches, as the setup page does, and an unreachable service never blocks it. The sentence in `TERMS_OF_USE.md` stands. Built in `0.117.0` |

## §4: the check of the six

- **D2.** It is needed in an incident, when somebody is at the host already. A button would also sign out whoever presses it. The command says how many sign-ins ended, and that an access token already given lasts until it expires.
- **D3.** `iss` names the provider as surely as an address does. Nobody is refused who signs in today: sui-id already refuses, when it is set up, a provider that does not promise to send `iss` (read in the code). An address for each provider would stop every existing sign-in until its operator had registered the new one.
- **D4.** Stopping it would sign people out of working apps after 15 minutes, without a word.
- **D5.** RFC 005 requires the refusal for an unencrypted directory; one rule for all values is easier to learn than two. The cost is real: a server with such a mistake would not come back after an upgrade. So the guide's order belongs to the change, and a test follows it.
- **D6.** One rule for one password, wherever it is typed. The operator can turn it off.
- **D1** failed in its first form and passed in the form above: as proposed, two stages would have delayed the first priority against the plan's own rule.
