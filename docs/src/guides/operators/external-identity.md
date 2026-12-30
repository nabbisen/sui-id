# LDAP and federated sign-in

Two ways to let people in who have no password here: an **LDAP directory**, whose
passwords sui-id checks, and **federated sign-in**, where another OpenID Connect
provider signs them in.

## When a person leaves

**Disable their account here too**, not only in the directory or at the provider. Open their page
under *People → Users* and choose **Disable**. That ends their sign-ins and refresh tokens at once.

Ending the account only at the other side stops new sign-ins, and nothing more. A sign-in they already have
lasts up to 12 hours. **An app they already use can keep its access with no end**, because each time it refreshes,
its refresh token starts a new full lifetime (14 days by default).

## External user sources — LDAP / Active Directory

The downloaded binary can do this. If you build sui-id yourself, add `--features ldap` to `cargo build`
or `cargo install`; without it, the blocks below are ignored, with a warning in the server log.

Configure one or more `[[user_sources]]` blocks in `sui-id.toml` to authenticate
users against an LDAP directory. See [configuration reference](../../reference/configuration.md)
for the full field list.

**Local accounts come first.** Only a name that has no local account is looked up in the
directory. If the directory cannot be reached, that is logged, and local accounts
can still sign in.

**Operational notes:**

- Somebody who signs in through LDAP for the first time gets an account here, for their
  sessions, second factors and audit records. Their password is not stored.
- An admin cannot reset the password of an LDAP-source user — the reset must
  happen in the upstream directory.
- Service account must be read-only (search + bind). Write-back is not supported.

---

## Federated sign-in (upstream OIDC)

### 1. Configure a provider

Add a `[[federation_providers]]` block per upstream identity provider. See
the [configuration reference](../../reference/configuration.md#federation_providers-rfc-004)
for every field and its rules. A block that breaks one stops sui-id from
starting, and the message names the provider and the field.

**Provision modes:**

- `link_only` (default): only somebody whose account here is already linked to
  their account there can sign in. Everybody else is refused, with a plain message on the
  sign-in page. **There is no page for making a link**, neither for the person nor for you:
  a first link exists only if you add a `federation_link` row to the database
  yourself, or if you use the other mode.
- `provision_on_first_login`: an account is made here, already enabled, the first time
  somebody signs in. The provider must say `email_verified = true`, or the
  sign-in is refused. **`email` and
  `email_verified` must be in the ID token itself** — sui-id never calls the
  upstream's userinfo endpoint. Some providers send these only from
  userinfo by default; Duende IdentityServer is one, unless the client sets
  [`AlwaysIncludeUserClaimsInIdToken`](https://docs.duendesoftware.com/identityserver/fundamentals/claims-lifecycle/)
  (default `false`) to `true`.

**Which to choose.** The question is who should be able to create an
account.
- **`provision_on_first_login` admits everyone the upstream can verify.** A
  new user is created enabled, and signed in, on their first visit. That is
  right when the upstream's accounts are all yours, such as a single-tenant
  Microsoft Entra issuer, or when open sign-up is what you want. **With a
  public provider such as Google it means anyone with a Google account**, and
  sui-id has no way to limit it to one email domain.
- **`link_only` admits only users an administrator has linked.** In this
  release that means one database row per user, created directly, before
  that user's first sign-in. That does not scale past a handful of people.

So: if you would not let every account at that upstream sign up, use
`link_only`, and accept its cost. Otherwise `provision_on_first_login`.

Every provider starts disabled, whatever the file says. You enable it in the
console, next.

### 2. Check and enable

Under *Sign-in → Federation providers*, a disabled provider offers **Check and enable**. sui-id then
contacts the provider, fetches its discovery document and its signing keys, and
enables it only if everything passes.

**Check only** makes the same check and enables nothing. The result of a check counts for
10 minutes.

### 3. What a refusal means

Every refusal names what to do next, as the admin console itself shows it:

| Refusal | What it means |
|---|---|
| "This provider no longer exists. Reload the list." | Someone else deleted it. Reload the page. |
| "The provider could not be updated. Try again, and check the server log if it persists." | A storage-layer failure on check, enable, disable, or delete. Try again. |
| "This provider is already enabled. Disable it first to check it again." | You can only check a *disabled* provider. |
| "This provider is still enabled. Disable it first, then delete it." | **Delete** only. A provider must be disabled before it can be deleted. |
| "No `[[federation_providers]]` block names this provider. Add one, then restart sui-id." | The provider's block is gone from the config file. Restore it and restart before checking or enabling. |
| "This provider's trust policy has not been recorded yet. Restart sui-id, and check the server log if it persists." | An internal inconsistency — restart, and if it does not clear, check the log. |
| "The upstream identity provider could not be reached. Check this host's network, DNS, and CA certificates, then check the server log." | A network or TLS problem reaching the upstream, not a configuration mismatch. |
| "The upstream's discovery document was refused. Check the server log for the reason." | The upstream's own `/.well-known/openid-configuration` failed one of sui-id's validation rules; the server log has the specific reason. |
| "The upstream's signing keys were refused, or none of them is usable. Check the server log for the reason." | A problem with the upstream's JWKS; the server log has the specific reason. |
| "The upstream does not accept this provider's client authentication method. Check client_secret_env against the upstream's client registration." | The upstream's discovery document does not list the auth method this provider's configuration implies (confidential vs. public client). |
| "The upstream does not sign with any algorithm this provider accepts. Add one it supports to id_token_algs, then restart sui-id." | No overlap between `id_token_algs` and what the upstream's discovery document advertises. |
| "The provider changed while the check was running. Run the check again." | Someone edited the provider mid-check. Run the check again. |
| "The provider changed since the check. Run it again." | The provider changed between a successful check and enabling it. Run the check again. |
| "The check is more than 10 minutes old. Run it again." | The freshness window above expired. Run the check again. |
| "Your identity confirmation expired while the check ran. Confirm it again, then run the check again." | Your admin step-up confirmation lapsed mid-check. Re-confirm, then retry. |
| "A `[[federation_providers]]` block still names this provider. Remove it and restart sui-id first, or it would be created again on restart." | **Delete** only: the provider is still configured. Remove the block, restart, then delete. |

### 4. Change a provider

Editing a trust field — `issuer`, `client_id`, `client_secret_env`,
`scopes`, `provision_mode`, `allowed_origins`, or `id_token_algs` — in the
config file applies on the next restart, and **disables the provider**
until it is checked again (step 2); the server logs a warning naming the
provider and exactly which fields changed. `display_name` is not trust
policy: it is reconciled on every boot without disabling anything.
Reordering `scopes`, `id_token_algs` or `allowed_origins` is not a change
— they are compared by meaning, not by text.

### 5. Disable, remove from configuration, or delete

- **Disable** (the enabled provider's own row, admin console) stops federated
  sign-in through it immediately — sign-ins in progress end, and linked
  users keep their links. Use this for a temporary pause; re-enabling
  needs a fresh check (step 2) either way.
- **Remove the `[[federation_providers]]` block from the config file**,
  then restart: sui-id disables the provider automatically, on the same
  boot, keeping its existing federation links. Use this to take a
  provider out of service from the configuration file alone, without the
  admin console. It is also the required first step before deleting it.
- **Delete** (admin console) permanently removes the provider row and cascades
  its federation links, and through them their pending two-factor authentication continuations
  — linked users themselves are kept. Delete requires the provider to be
  both disabled and unconfigured (no matching block). So remove its block
  and restart first, which also disables it; delete second. Disabling
  alone is not enough: a provider whose block remains would be created
  again on the next restart.

### 6. Unlink a user (from that user's own admin page)

An administrator can unlink one user from one federation provider. This
ends that user's ability to sign in through that provider. It does
**not** end the sign-ins they already have, or the tokens an
application already got. To end those, disable the account, on the same page.
**You cannot undo it in this release**: there is no action that links a user again.

### 7. Audit events

Every state change above writes an audit event — see the [audit-event
reference](../../reference/audit-events.md)'s "Federation provider
configuration events" and "Federation events" sections. Changes that sui-id makes itself, at a
start, have no actor.

### 8. What sui-id trusts the provider for

- It reads who the person is from the signed ID token only. It does not use or keep the provider's access token.
- If the person has a second factor here, it is asked for after the provider's sign-in. What the
  provider says about its own second factor is not accepted instead. **If they have none here, nothing more is
  asked**, except that an administrator or auditor cannot use the console without one.
- If the provider names an email address that already belongs to an account here without a
  link to that provider, the sign-in is refused, and `auth.federation.takeover_blocked` is
  recorded. So nobody takes over an account by using its address elsewhere.
