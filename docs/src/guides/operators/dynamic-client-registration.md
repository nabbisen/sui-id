# Dynamic client registration

## Dynamic client registration (RFC 7591)

Third-party applications can self-register via `POST /oauth2/register` using
an initial-access token:

```sh
sui-id admin registration-token issue --config sui-id.toml \
  --max-uses 1 --note "Acme Corp onboarding"
```

Dynamically-registered clients start **disabled**. An administrator must enable
them in the admin console before they can obtain tokens. This is intentional —
operators review third-party registrations before granting access.

See the [OIDC API reference](../../reference/oidc-api.md#dynamic-client-registration-rfc-7591)
for the request/response format.

---

