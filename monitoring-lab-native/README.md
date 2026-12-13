# Native Windows Monitoring Lab

This project stages a standalone Windows amd64 Prometheus 3.13.6 LTS and Grafana OSS 13.3.2 pilot. The sibling [Compose project](../monitoring-lab/README.md) provides the portable Linux-container path. The two variants share the [seven-panel dashboard source](../monitoring-lab/grafana/dashboards/prometheus-self-monitoring.json) and use separate databases and lifecycle controls.

| Endpoint | Local URL |
|---|---|
| Prometheus | http://127.0.0.1:9090 |
| Grafana | http://127.0.0.1:3000 |
| Grafana datasource | http://127.0.0.1:9090 |

Use the [validation runbook](docs/validation.md) and keep the [rollback instructions](docs/rollback.md) open in a separate terminal. Run Windows PowerShell as a standard user. Each service supervisor uses its own dedicated foreground Windows console. The supervisor owns its service process and retains logs and exit evidence.

The approved package URLs, lengths, and hashes are in [packages.lock.json](packages.lock.json). The archive installer stages packages in private versioned directories and checks the contents before launch. The layout adds private ignored directories for archives, binaries, TSDB and SQLite, credentials, logs, and per-run evidence as they are needed. Source scripts and templates are versionable. Runtime data and screenshots remain private.

## Credentials

At the Grafana checkpoint, use the validation script to create the private secrets directory. The operator creates the following files using a password manager and a local editor. Save each as a single line of UTF-8 text with no byte order mark.

- **grafana-admin-password.txt** contains a unique random administrator password of at least 20 characters.
- **grafana-secret-key.txt** contains a separate random secret key of at least 32 characters. Keep this key with the native SQLite database across restarts.

The launcher verifies the file ACLs and uses Grafana's native file provider. Enter the administrator password only at the local browser login or the runbook's secure console prompt. Store credential material in the password manager and the ACL-restricted files. SQLite applies the administrator bootstrap password only on database initialization. If this native database already exists, use its established credential.
