# Deployment guide

From a fresh Linux server to a hardened sui-id, in the order you do it. Where
there is a choice, this guide makes one; take the alternative if you have a
reason to. For what comes up later, see the [operator's guide](operators.md).

Read [Is sui-id production-ready?](../getting-started/faq.md#is-sui-id-production-ready)
first.

Commands run as `root`, unless they start with `sudo -u sui-id`. The example uses Debian 12 / Ubuntu 24.04 syntax; it ports cleanly to
RHEL-family distributions with the obvious substitutions
(`apt` → `dnf`; the paths and the `systemctl` commands are the same).

## What you need before you start

- A Linux host with a public IPv4 or IPv6 address you control.
- A DNS name pointed at it. The rest of this guide assumes
  `idp.example.com`. Substitute your own throughout.
- Root or sudo access on the host.
- Inbound TCP/443 reachable from the internet (or your private
  network, if this is for an intranet).
- An email address for the certificate authority's expiry warnings.

## 1. System packages

```bash
apt update
apt install -y \
  ca-certificates \
  curl \
  caddy \
  cron \
  libssl3 \
  sqlite3
```

Notes:

- `caddy` gives you HTTPS with automatic certificate renewal in one
  step. If you already run nginx and prefer to keep it that way,
  skip this and follow the nginx variant in §5 below.
- `libssl3` is needed only by a binary you built yourself. The downloaded
  one has it inside.
- `sqlite3` is optional — for inspecting the database during
  troubleshooting. sui-id itself bundles its SQLite library.

## 2. A dedicated user

sui-id should not run as `root` and should not own anything outside
its own state directory.

```bash
useradd --system --create-home --home-dir /var/lib/sui-id \
        --shell /usr/sbin/nologin \
        --comment "sui-id OIDC provider" \
        sui-id
install -d -m 0750 -o sui-id -g sui-id /etc/sui-id
install -d -m 0750 -o sui-id -g sui-id /var/lib/sui-id
install -d -m 0750 -o sui-id -g sui-id /var/log/sui-id
install -d -m 0750 -o sui-id -g sui-id /var/backups/sui-id
```

The `0750` permissions matter: the master key file ends up in
`/var/lib/sui-id`, and a stolen master key plus a stolen
`sui-id.sqlite` reads every encrypted column. Don't make either
world-readable.

## 3. Install the binary

If you download the prebuilt binary from the GitHub Release (no
toolchain on this host at all):

```bash
install -m 0755 -o root -g root sui-id-x86_64-unknown-linux-musl /usr/local/bin/sui-id
sui-id version
```

Verify the download **before** this step — the checksum and the
build-provenance attestation — exactly as the [Quick Start's own
download section](../getting-started/quick-start.md#download-the-binary-no-toolchain-needed)
does; that is not repeated here.

If you build from source on the deployment host:

```bash
apt install -y curl build-essential pkg-config libssl-dev
curl https://sh.rustup.rs -sSf | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
git clone https://github.com/nabbisen/sui-id.git
cd sui-id
cargo build --release
install -m 0755 target/release/sui-id /usr/local/bin/sui-id
```

If you build elsewhere and copy:

```bash
# On the build host
cargo build --release
ldd target/release/sui-id   # confirm it pulls libssl.so.3, glibc, etc.
scp target/release/sui-id deploy@idp.example.com:/tmp/sui-id

# On the deployment host
install -m 0755 -o root -g root /tmp/sui-id /usr/local/bin/sui-id
sui-id version
```

A binary you built needs `libssl.so.3` from the system. The downloaded one
needs only the CA bundle from §1.

## 4. Configuration

```bash
sui-id init --production --output /etc/sui-id/sui-id.toml
chown root:sui-id /etc/sui-id/sui-id.toml
chmod 0640 /etc/sui-id/sui-id.toml
```

Two settings in it need your own values: `issuer`, and `trusted_proxies`, which
starts empty. The file should then read like this:

```toml
[server]
listen_addr = "127.0.0.1:8801"
# This is the URL your relying parties will hit, ending up in `iss`
# in every issued token. WebAuthn derives `rp_id` from the host
# part. Once you put real users on the system, changing this
# invalidates every previously-issued token and every registered
# passkey — choose carefully and do not change it.
issuer = "https://idp.example.com"
cookie_secure = true
# Trust X-Forwarded-For only from the IP your reverse proxy uses
# to reach sui-id. 127.0.0.1/32 is the right answer for the same-
# host setup in this guide. Don't add ranges you don't trust;
# anything in this list can spoof a client IP and bypass rate
# limiting per address.
trusted_proxies = ["127.0.0.1/32", "::1/128"]

[storage]
db_path = "/var/lib/sui-id/sui-id.sqlite"
key_file = "/var/lib/sui-id/sui-id.key"

[tokens]
access_lifetime_secs = 900
id_token_lifetime_secs = 900
refresh_lifetime_secs = 1209600

[log]
format = "json"
filter = "info,sui_id=info,sui_id_core=info,sui_id_store=info"
```

Check it. This reads the file and says what is wrong, if anything is:

```bash
sudo -u sui-id sui-id config check --config /etc/sui-id/sui-id.toml
```

The server makes the same check when it starts. Every setting is in the
[configuration reference](../reference/configuration.md).

## 5. HTTPS termination

sui-id listens on plain HTTP. A reverse proxy puts HTTPS in front of
it, takes care of certificates, and forwards to the local socket.

### Caddy (recommended)

`/etc/caddy/Caddyfile`:

```
idp.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8801 {
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto {scheme}
        header_up X-Forwarded-Host {host}
    }
}
```

```bash
systemctl reload caddy
```

Caddy's automatic TLS picks the cert up from Let's Encrypt; the only
prerequisites are that the DNS record for `idp.example.com` already
points at this host and that ports 80 + 443 are open in the
firewall.

### nginx (alternative)

If you would rather use nginx with `certbot`:

```bash
apt install -y nginx certbot python3-certbot-nginx
certbot --nginx -d idp.example.com -m you@example.com --agree-tos
```

Then edit `/etc/nginx/sites-available/idp.example.com.conf` to add
the reverse-proxy stanza. The minimal block:

```nginx
location / {
    proxy_pass         http://127.0.0.1:8801;
    proxy_set_header   Host              $host;
    proxy_set_header   X-Forwarded-For   $remote_addr;
    proxy_set_header   X-Forwarded-Proto $scheme;
    proxy_set_header   X-Forwarded-Host  $host;
}
```

```bash
systemctl reload nginx
```

Neither proxy sets security headers, on purpose. sui-id sends
`Content-Security-Policy` (including `frame-ancestors 'none'`),
`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy`, `Permissions-Policy` and, with `cookie_secure = true`,
`Strict-Transport-Security` on every response. A proxy that sets them again
replaces or duplicates them with weaker values.

## 6. systemd unit

`/etc/systemd/system/sui-id.service`:

```ini
[Unit]
Description=sui-id OpenID Connect provider
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sui-id
Group=sui-id
ExecStart=/usr/local/bin/sui-id --config /etc/sui-id/sui-id.toml
Restart=on-failure
RestartSec=2s
# Exit 65 means the database is not one this build can use (see "Exit codes"
# below). Restarting cannot fix that, so do not.
RestartPreventExitStatus=65

# Read-only filesystem except the explicit state directory.
ProtectSystem=strict
ReadWritePaths=/var/lib/sui-id /var/log/sui-id /var/backups/sui-id
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload
systemctl enable --now sui-id
systemctl status sui-id
```

### Exit codes

sui-id uses these, and no others:

| Code | Meaning |
|---|---|
| `0` | Success. |
| `65` | The database is not one this build can use: its schema is **newer** than this build understands, or its schema version is **unreadable** (or missing from a database that has tables). Nothing was written to it. |
| `2` | The command line was wrong: an unknown option, or a missing value. |
| `1` | Everything else. |

A refused pre-migration backup (not enough free space beside the
database) is exit `1`, so `Restart=on-failure` retries it until
systemd's start limit — harmless, since the check writes nothing, but
the cause is the first line on stderr and in the log. Do not add `1` to
`RestartPreventExitStatus`: it covers every other failure too.

`65` is `EX_DATAERR` from `sysexits.h`. Both refusals use it, so
`RestartPreventExitStatus=65` in the unit above covers both; without it,
`Restart=on-failure` restarts a refusing service every two seconds until
systemd's start limit stops it. The refusal is one line, first and alone on
stderr (and one `error` event in the log where logging is configured); see
[A database this version cannot use](upgrade.md#a-database-this-version-cannot-use).

### Hardening

The hardening directives in the unit are the usual ones for an unprivileged
HTTP service. sui-id works without them; together they limit what a successful
attack could reach. `systemd-analyze security sui-id` shows the result.
`ReadWritePaths` names the directories made in [step 2](#2-a-dedicated-user). A
path outside them, for example for backups, has to be added there.

## 7. Bootstrap the admin

Create the first administrator on the command line or in a browser. The command
line suits scripts.

### Option A: on the command line

Run `sui-id setup` while the service is stopped:

```bash
systemctl stop sui-id
sudo -u sui-id sui-id setup \
  --config /etc/sui-id/sui-id.toml \
  --admin-username admin \
  --admin-email admin@idp.example.com
```

A random 24-character password is printed once to stdout. Save it
immediately. Then start the service:

```bash
systemctl start sui-id
```

To choose the password yourself, supply it through `SUI_ID_ADMIN_PASSWORD`;
it is then not printed. `sudo` drops environment variables by default, so pass
the variable through explicitly, and read it without echo so it stays out of
the command line and the shell history:

```bash
read -rs SUI_ID_ADMIN_PASSWORD && export SUI_ID_ADMIN_PASSWORD
sudo -u sui-id --preserve-env=SUI_ID_ADMIN_PASSWORD sui-id setup \
    --config /etc/sui-id/sui-id.toml \
    --admin-username admin
unset SUI_ID_ADMIN_PASSWORD
```

Preserving the variable needs a sudoers rule that allows it, which an account
with full `sudo` rights has (`sudoers(5)`: `SETENV` is implied for `ALL`);
otherwise `sudo` refuses with an error rather than silently dropping the
variable (`sudo(8)`, `--preserve-env=list`).

There is no option that takes the password: other users of the host can read a
command line, and it stays in the shell's history.

### Option B: in a browser

Until setup is done, every start prints a setup link. Read it from the journal:

```bash
journalctl -u sui-id --since "1 minute ago" | grep -A2 "begin setup"
```

Open the link (`https://idp.example.com/setup?token=…`) and create your
administrator account. It works until setup is done. After that, `/setup` leads
to the sign-in page.

If you cannot find it, restart the service, and it prints a new one:

```bash
systemctl restart sui-id
journalctl -u sui-id --since "1 minute ago" | grep -A2 "begin setup"
```

## 8. Enable two-factor authentication on the admin account

The admin console stays closed until this account has a second factor.

1. Sign in at `https://idp.example.com/admin/login`. You arrive on your account
   page.
2. Set up an authenticator app **and** save the recovery codes, or register a
   passkey, or both.
3. Sign out and sign back in, to see that the second factor works.
4. Open the console, at `/admin`.

If a single device holds your only second factor and the device is
lost, the recovery codes (or another passkey on a separate device)
are how you get back in. Without any of them, you need
[access to the host](operators/authentication-hardening.md#a-sole-administrator-who-lost-every-factor).

## 9. Backups

`sui-id backup` produces an atomic, hot snapshot of the database and
master key in a single tar file. Schedule it.

For backups that stay on the same trust boundary as the host (e.g.
a local backup volume on the same machine, or a same-VPC backup
host), the plain form is fine:

`/etc/cron.d/sui-id-backup` (local-only retention):

A crontab has no line continuation — each entry below is one physical
line, however it wraps on this page:

```
SHELL=/bin/sh
PATH=/usr/local/bin:/usr/bin:/bin
MAILTO=you@example.com

# Daily at 03:17. Keep 30 days.
17 3 * * * sui-id /usr/local/bin/sui-id backup create --config /etc/sui-id/sui-id.toml --to /var/backups/sui-id/sui-id-$(date +\%Y-\%m-\%d).tar
27 3 * * * sui-id find /var/backups/sui-id -name 'sui-id-*.tar' -mtime +30 -delete
```

Put your own address in `MAILTO`. Without it, cron reports a failure to the `sui-id`
account, whose mail nobody reads. The host must be able to send mail.

The plain backup tar file contains the master key. Treat it with the
same care as any other secret: restrict who can read it, encrypt the
filesystem under it, restrict the backup host as if it were the
sui-id host itself.

For backups that will leave the trust boundary — cloud object
storage, off-site media, anywhere you wouldn't put the unencrypted
key file — use `--encrypt`:

```
# Daily at 03:17. Encrypted with a passphrase from a sealed file.
17 3 * * * sui-id SUI_ID_BACKUP_PASSPHRASE="$(cat /etc/sui-id/backup.pass)" /usr/local/bin/sui-id backup create --config /etc/sui-id/sui-id.toml --to /var/backups/sui-id/sui-id-$(date +\%Y-\%m-\%d).tar.enc --encrypt
27 3 * * * sui-id find /var/backups/sui-id -name 'sui-id-*.tar.enc' -mtime +30 -delete
```

The passphrase file (`/etc/sui-id/backup.pass`, mode `0600`, owned
by the `sui-id` user) holds a 32+ character random passphrase.
Generate it once with `head -c 32 /dev/urandom | base64`. Store a
copy in your password manager — losing the passphrase makes the
encrypted backups unrecoverable.

To copy the encrypted backups to another host, and nothing else:

```
37 3 * * * sui-id rsync -a --include='*.tar.enc' --exclude='*' /var/backups/sui-id/ backup-host:/srv/backups/sui-id/
```

- **Keep the two filters.** Plain backups lie in the same directory, also the one that you make
  before an upgrade, and each of them contains the master key.
- **Do not add `--delete`.** If this host is lost or built again, its directory is empty, and
  `--delete` would then erase the copies you need. Remove old copies on the backup host itself.

Before relying on a backup, verify it. A daily smoke test for each form
you produce — `/var/log/sui-id` is already there and writable by the
`sui-id` user (§2); `/var/log` itself is not, so the log path is under
it. Only stdout is redirected to the file; a failure's own error text
is left to go to cron's mail, the way cron already notifies you of a
job that printed something — redirecting it into the file too would
leave a failure sitting unread in a log nobody watches:

```
46 3 * * * sui-id /usr/local/bin/sui-id backup verify --from /var/backups/sui-id/sui-id-$(date +\%Y-\%m-\%d).tar >> /var/log/sui-id/backup-verify.log
47 3 * * * sui-id SUI_ID_BACKUP_PASSPHRASE="$(cat /etc/sui-id/backup.pass)" /usr/local/bin/sui-id backup verify --from /var/backups/sui-id/sui-id-$(date +\%Y-\%m-\%d).tar.enc --decrypt >> /var/log/sui-id/backup-verify.log
```

`backup verify` reads the file, runs a SQLite integrity check on
the inner snapshot, and prints the manifest. It writes nothing to
the backup or to the configured storage paths; the only file it
creates is a temporary copy of the snapshot, under the system
temporary directory, for the integrity check. It removes that copy
once the check has run. If this command fails, alert.

A passing `verify` does not fully predict a passing `restore`: `verify`
never looks at the destination, so it cannot see a database already at
that path (`restore` refuses it without `--force`). It checks the key in
the archive, not a different one set in `SUI_ID_MASTER_KEY` when you
restore.

To restore onto a fresh host — nothing yet at the configured database
or key file path — copy a tar to the new host, and make sure the
`sui-id` account can read it: the archive is written at mode `0600`, so
a plain `cp`/`scp` as another account (`root`, typically) leaves it
owned by that account, unreadable to `sui-id`. For example:

```bash
install -o sui-id -g sui-id -m 0600 /tmp/sui-id-2026-04-15.tar /var/backups/sui-id/
```

Then, stopped, and as the `sui-id` account — the same way `sui-id setup`
runs (§7) — not as `root`, or the restored database and key end up
owned by `root` at mode `0600`, which the service (running as `sui-id`)
then cannot open:

```bash
systemctl stop sui-id

# Plain
sudo -u sui-id sui-id backup restore --config /etc/sui-id/sui-id.toml \
                       --from /var/backups/sui-id/sui-id-2026-04-15.tar

# Encrypted
read -rs SUI_ID_BACKUP_PASSPHRASE && export SUI_ID_BACKUP_PASSPHRASE
sudo -u sui-id --preserve-env=SUI_ID_BACKUP_PASSPHRASE sui-id backup restore \
  --config /etc/sui-id/sui-id.toml \
  --from /var/backups/sui-id/sui-id-2026-04-15.tar.enc --decrypt
unset SUI_ID_BACKUP_PASSPHRASE

systemctl start sui-id
```

Add `--force` only when the destination already has a database or key
file you mean to replace (recovering past the point you took this
backup, say) — it switches off the refusal that exists to protect
them. On a fresh host there is nothing there to protect.

## 10. Health checks and monitoring

sui-id exposes `/healthz` over HTTP. It returns `200 OK` when the
process can read the database and `500` otherwise. Wire it into
whatever you use:

- A Caddy / nginx upstream health probe.
- A pull-based monitor (`curl -fsS https://idp.example.com/healthz`)
  triggered by Prometheus blackbox exporter, monit, etc.

Do not set `WatchdogSec=` in the unit. sui-id sends no watchdog
notifications, so systemd would treat a healthy server as stalled.

For more, see [Prometheus metrics](operators/monitoring.md) and
[what to alert on](operators/logging-and-audit.md#security-events).

The audit log is a table in the database, `audit_log`. Useful queries:

```sql
-- Recent failed sign-ins.
SELECT at, action, target, note
FROM audit_log
WHERE action = 'auth.login.failure'
ORDER BY seq DESC LIMIT 50;

-- Two-factor authentication resets — you want this clean. Every row here is an admin
-- forcibly removing a user's second factor.
SELECT at, actor, target, note
FROM audit_log
WHERE action = 'mfa.admin_reset'
ORDER BY seq DESC;
```

If you ship logs centrally, point your collector at the journal and
filter by `_SYSTEMD_UNIT=sui-id.service`. The `[log]` section's
`format = "json"` produces structured records the collector can
parse directly.

## 11. Upgrades

Follow the [upgrade guide](upgrade.md). It has the commands for the installation made here, what
to read before you start, and the way back.

## 12. Things to verify after deployment

A short checklist to run through with a browser and `curl` once
sui-id is live:

```bash
# Discovery document is reachable and lists the right issuer.
curl -fsS https://idp.example.com/.well-known/openid-configuration | jq .issuer

# JWKS is present and has at least one signing key.
curl -fsS https://idp.example.com/.well-known/jwks.json | jq '.keys | length'

# /healthz is 200.
curl -fsSI https://idp.example.com/healthz | head -1

# /setup is gone (it should redirect to /admin/login once setup ran).
curl -fsSI https://idp.example.com/setup | head -1
```

In the browser:

- `https://idp.example.com/admin` should redirect to login.
- After signing in, the dashboard shows one user and no apps.
- Register your first app under *Applications → Apps*. Its secret is
  shown only once, on the page that follows; store it where the
  application needs it before you leave that page.

## What's next

- [Operator's guide](operators.md): what to do when somebody cannot sign in,
  and everything else that comes up later.
- [OIDC API reference](../reference/oidc-api.md): how to connect an
  application once you have registered it.
- [Threat model](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md): what sui-id defends
  against and what it does not. Worth reading before you deploy somewhere
  visible to the internet.
