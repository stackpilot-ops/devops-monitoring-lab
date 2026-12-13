# Monitoring Lab

A local Docker Compose lab for Prometheus self-monitoring and a provisioned Grafana dashboard. The default profile contains Prometheus. Grafana is enabled at a separate checkpoint after the Prometheus pilot.

| Service | Windows endpoint | Pilot stage |
|---|---|---|
| Prometheus | `http://127.0.0.1:9090` | First approved runtime stage |
| Grafana | `http://127.0.0.1:3000` | Separate approval after Prometheus validation |

## Offline configuration check

Run these commands from this directory. The Grafana profile check parses the credential reference without requiring the deployment secret.

```powershell
docker compose -p monitoring-lab config --quiet
docker compose -p monitoring-lab --profile grafana config --quiet
```

The [architecture](docs/architecture.md) describes the configuration and trust boundaries. Follow the [validation runbook](docs/validation.md) only after runtime approval. See [rollback](docs/rollback.md) for the project-scoped stop procedure and [the validation summary](../docs/validation-summary.md) for the observed results.

## Grafana credentials

At the separate Grafana checkpoint, use a password manager to create a unique random administrator password of at least 20 characters. Store it as a single line in a UTF-8 file without a byte order mark at `secrets/grafana-admin-password.txt`. Restrict access to the file using the Windows user profile or file permissions. Compose mounts the file into Grafana as a secret. The entrypoint requires a readable file and a password of at least 20 characters. Grafana's initial administrator password applies when it initializes an empty SQLite database. For a retained database, use the existing administrator credentials or Grafana's supported password reset procedure. Keep the password out of `.env`, shell history, screenshots, and version control.
