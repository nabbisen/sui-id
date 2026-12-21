# Systemd unit

## Systemd unit

See the deployment guide's [*systemd unit*](../deployment.md#6-systemd-unit)
for the unit file itself, kept in one place so this page and that one can't
drift apart the way they once did: its `ReadWritePaths` match the three
directories that guide's own install steps create, and its
`RestartPreventExitStatus=65` is `EXIT_DATABASE_REFUSED`
(`crates/sui-id/src/runtime/database.rs`) — restarting cannot fix a database
this build refuses to use, so the unit does not try.

