# Operator's guide

> **Scope.** sui-id is a single-realm, first-party IdP. One flat
> namespace of users, one of clients, three human roles. For
> multi-tenant requirements see RFC 025. For the project's design
> philosophy see the Scope section in [README.md](https://github.com/nabbisen/sui-id/blob/main/README.md).

This reference is split by task:

- [Roles and the single-realm model](operators/concepts.md)
- [Installing and configuring](operators/installing-and-configuring.md)
- [The master key](operators/master-key.md)
- [Dev mode and first run](operators/dev-mode-and-first-run.md)
- [Email features](operators/email.md)
- [Backup and restore](operators/backup-and-restore.md)
- [Reverse proxying, security headers and CORS](operators/http-hardening.md)
- [Logging and audit log integrity](operators/logging-and-audit.md)
- [Systemd unit](operators/systemd-unit.md)
- [Signing key rotation](operators/signing-key-rotation.md)
- [Multi-factor authentication, WebAuthn and account lockout](operators/authentication-hardening.md)
- [Self-service security (`/me/security`)](operators/self-service-security.md)
- [Per-client scope policy](operators/client-scope-policy.md)
- [External user sources and federated sign-in](operators/external-identity.md)
- [Prometheus metrics](operators/monitoring.md)
- [Dynamic client registration (RFC 7591)](operators/dynamic-client-registration.md)
- [Auditing dependencies for known vulnerabilities](operators/dependency-auditing.md)

Version-specific upgrade notes live in the [upgrade guide](upgrade.md), not here.

## Further reading

- [the deployment guide](deployment.md) is a chronological install
  walkthrough — useful when setting sui-id up for the first time on
  a new host.
- [`docs/threat-model.md`](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md) describes what sui-id defends
  against, what it does not, and what assumptions an operator must
  uphold for the design to work.
- [the OIDC API reference](../reference/oidc-api.md) is the corresponding
  guide for developers integrating an application against a sui-id
  instance.
