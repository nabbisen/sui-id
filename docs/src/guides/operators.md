# Operator's guide

For whoever looks after a running sui-id. If there is no server yet, start with
the [deployment guide](deployment.md).

## Somebody cannot sign in

| What happened | Where to go |
|---|---|
| They forgot their password | [Issuing a recovery link](dangerous-operations.md#issuing-a-recovery-link) |
| They lost their second factor | [Resetting it from the console](operators/authentication-hardening.md#admin-initiated-mfa-reset) |
| The only administrator is locked out | [Recovering from the host](operators/authentication-hardening.md#a-sole-administrator-who-lost-every-factor) |
| Too many wrong passwords locked the account | [Unlocking it](operators/authentication-hardening.md#recovering-a-locked-out-user) |
| A person leaves | [Disabling the account here](operators/external-identity.md#when-a-person-leaves), also when they sign in through a directory or another provider |

## Look after the server

| You want to | Read |
|---|---|
| Make, check or restore a backup | [Backup and restore](operators/backup-and-restore.md) |
| Move to another host | [Migrating to a new host](operators/backup-and-restore.md#migrating-to-a-new-host) |
| Upgrade, or go back | [Upgrade guide](upgrade.md) |
| Keep, back up or change the master key | [The master key](operators/master-key.md) |
| Change the key that signs tokens | [Signing key rotation](operators/signing-key-rotation.md) |
| Put it behind a proxy, or check its headers | [Reverse proxy, security headers and CORS](operators/http-hardening.md) |
| Read the logs, and set up alerts | [Logging and the audit log](operators/logging-and-audit.md) |
| Collect metrics | [Prometheus metrics](operators/monitoring.md) |
| Check a build's dependencies | [Auditing dependencies](operators/dependency-auditing.md) |

## Set the rules

| You want to | Read |
|---|---|
| Know what each role may do, and limit what an app may ask for | [Roles, people and apps](operators/concepts.md) |
| Let other people register apps | [Dynamic client registration](operators/concepts.md#dynamic-client-registration) |
| Decide on second factors and lockouts | [Two-factor authentication and lockout](operators/authentication-hardening.md) |
| Set the password rules | [Passwords and the account page](operators/self-service-security.md) |
| Limit how long a sign-in lasts | [Session policy](operators/session-policy.md) |
| Send mail | [Email](operators/email.md) |
| Use a directory, or another identity provider | [LDAP and federated sign-in](operators/external-identity.md) |
| Know what a dangerous action does before you do it | [Dangerous operations](dangerous-operations.md) |

## Reference

[Every command](../reference/cli.md), [every setting](../reference/configuration.md),
[every audit event](../reference/audit-events.md), and
[what sui-id defends against](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md).
