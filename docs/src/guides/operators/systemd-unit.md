## Systemd unit

```ini
[Unit]
Description=sui-id
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/sui-id --config /etc/sui-id/sui-id.toml
Restart=on-failure
User=sui-id
Group=sui-id
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/sui-id
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

