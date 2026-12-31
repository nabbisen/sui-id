# Dangerous operations

What happens when you disable, delete, reset or replace something, and whether
you can undo it. Read the row before you press the button.

## What every one of them asks

1. **A confirmation page**, for the ones that can hurt: what will happen, to
   whom, and whether it can be undone. Many have a field for a reason. The server refuses
   the action without this page.
2. **Proof that it is you**, if you last gave it more than five minutes ago: a code from
   your authenticator app or a passkey. The proof is checked again at the
   moment the change is saved. If it ran out in between, nothing changes, and you
   are asked again.
3. **A record in the audit log**, written together with the change. If the record cannot
   be written, the change is not made. It names who did it, what authorized it
   (`step_up=…`) and the reason, if you gave one.

## People

| Action | Can it be undone? | What it does | Audit event |
|---|---|---|---|
| **Disable** | Yes: enable the account again | Ends all sign-ins and refresh tokens at once. The person cannot sign in | `user.disable` |
| **Delete** | No | The same, and the account leaves the lists. Its records stay in the audit log, and its name stays reserved | `user.delete` |
| **Reset two-factor** | Not by you: the person sets it up again | Removes their authenticator app, recovery codes and all passkeys. **It does not end their sign-ins** | `mfa.admin_reset` |
| **Issue recovery link** | No, but a new link, or disabling the account, makes it stop working | Makes a link with which its holder can choose a new password. See [below](#issuing-a-recovery-link) | `user.recovery_link.issued` |
| **Change the role** | Yes | Gives or takes away access to the console. The only admin who can sign in keeps the role | `user.role_change` |
| **Rename** | Yes: rename back | Changes the name they sign in with. Sessions go on. The old name stays reserved, under *Retired names* | `user.username_change` |
| **Release a name** | No | Lets anybody take a name that a renamed or deleted account had | `user.username_release` |
| **Unlink from a provider** | No, in this release | They can no longer sign in through that provider. **It does not end their sign-ins** | `federation.link.deleted` |

## Apps

| Action | Can it be undone? | What it does | Audit event |
|---|---|---|---|
| **Disable** | Yes: enable the app again | Nobody can sign in to it, and its refresh tokens are revoked | `client.disable` |
| **Delete** | No | The same, and the app leaves the list | `client.delete` |
| **Rotate secret** | No | The old secret stops working at once. The app fails until it has the new one, which is shown once | `client.rotate_secret` |

Access tokens and ID tokens that an app already has stay valid until they
expire, 15 minutes by default, because applications check them without asking sui-id.

## Signing keys and providers

| Action | Can it be undone? | What it does | Audit event |
|---|---|---|---|
| **Rotate signing key** | No, and nothing breaks | A new key starts signing after five minutes. The old one stays published. See [Signing key rotation](operators/signing-key-rotation.md) | `signing_key.rotate` |
| **Delete signing key** | No | Tokens signed with it are refused from then on. Only a retired key can be deleted | `signing_key.delete` |
| **Disable a provider** | Yes: check it and enable it again | Nobody can sign in through it. Links are kept | `federation.provider.disabled` |
| **Delete a provider** | No | The same, and every link to it is deleted. The accounts stay | `federation.provider.deleted` |

## Settings

Making a rule **stricter** is saved at once. Making it **weaker** (a longer
or no idle timeout, more sessions, a shorter minimum password, a lower breach check)
shows what will change for everybody, and asks for the proof first. So does a change to the mail
server.

## Issuing a recovery link

For a person who cannot use *Forgot your password?*, because they have no verified
address or because mail is not set up. It is a link, not a password: **they choose
the new password, and you never see it.** It works once, for 30 minutes, and needs no
mail server.

It changes the password and nothing else. If they have a second factor, they still
need it. If that is lost too, use *Reset two-factor* as well.

**Before you start, make sure who is asking.** Nothing in sui-id can tell who
is at the other end, so this is the only protection against somebody talking
their way into another person's account:

- call back a number you already have on record, or meet them;
- never send the link to an address or a number that came with the request.

Then:

1. Open the person's page under *People → Users*, and choose **Issue recovery link**.
2. Give a reason: one line, up to 200 characters. It goes into the audit log.
3. Confirm. The next page shows the link and its token, **once**. Copy the link
   before you leave the page.
4. Give it to them at once. If the part after `#` was lost on the way, they can paste the token
   on the page instead.

When they are done, all their old sign-ins have ended, and the audit log has
`auth.password.reset_completed` with `origin=web`.

**When it is refused.** Nothing changes, and the page says why:

| Whose link | What to do instead |
|---|---|
| Your own | Change your password on your account page |
| Another administrator's, unless the account has never been used | [Issue it from the host](operators/authentication-hardening.md#issuing-a-recovery-link-from-the-host) |
| Somebody who signs in through a directory or a provider | Their password is not kept here. Reset it there |
| A disabled or deleted account | Enable the account first. A deleted one cannot come back |

One administrator can issue five links an hour, and 50 an hour for new accounts that have
never been used.

## On your own account page

Everybody can do these to their own account. They ask for the same proof, and
write a record, but ask for no reason: turning off the authenticator app, deleting
a passkey, making new recovery codes, changing the email address, and signing out everywhere else.

## If you find a record that nobody can explain

1. **Who?** The `actor` is the account that did it. Without an actor and with `via=cli`, it was
   done on the host.
2. **Why?** Look for `reason=` in the note. If there is none, ask that
   person.
3. **How was it authorized?** Look at `step_up=`. A value that starts with
   `fresh:password:` or `fresh:federated:` means that the account had no
   second factor. See [Reading `step_up=`](operators/logging-and-audit.md#reading-step_up).
4. **What else happened around it?** Several in a few minutes look like planned
   work. A single one at an odd hour deserves a closer look.

If somebody else used the account: disable it, which ends its sign-ins at once, and then look at
everything it did.

A dangerous action that went through without its confirmation page is a defect.
Please [report it privately](https://github.com/nabbisen/sui-id/security/advisories/new).

Every event and its fields are in the [audit event reference](../reference/audit-events.md).
