# Architecture

The project uses Docker Desktop's local Linux engine on WSL 2. Windows publishes the browser endpoints on loopback. Inside the project bridge, Grafana uses Docker DNS to reach Prometheus at `http://prometheus:9090`. Prometheus scrapes its own HTTP endpoint on its container loopback. Dashboard data describes the Prometheus scrape, process, and local TSDB.

| Service | Image variant | Memory cap | CPU cap | Persistent path |
|---|---|---:|---:|---|
| Prometheus | 3.13.6 LTS, BusyBox, Linux amd64 | 192 MiB | 0.50 | `/prometheus` |
| Grafana | 13.3.2 OSS, Alpine, Linux amd64 | 512 MiB | 1.00 | `/var/lib/grafana` |

Both images are pinned to their Linux amd64 manifest digests, and the data paths map to separate project-owned named volumes. The core pair's total declared memory is 704 MiB, excluding Windows, Docker Desktop, WSL 2, and the browser. Each container has a CPU cap, no automatic restart, and up to three Docker JSON log files capped at 5 MiB each. [Compose service reference](https://docs.docker.com/reference/compose-file/services/) · [Docker JSON logging](https://docs.docker.com/engine/logging/drivers/json-file/)

Prometheus keeps a single 60-second self-scrape and evaluates rules every 60 seconds. The five-second scrape timeout and 2,000-sample limit apply to the self-scrape. Query limits are five concurrent queries, two million samples per query, and a 15-second timeout. Retention uses `24h` and `256MB`, where the latter is 256 MiB in Prometheus units. **Retention size is not a hard filesystem quota.** Only persistent blocks can be deleted to honor retention. The WAL, head data, and compaction can require additional space. Inspect the TSDB at 512 MiB and monitor free space on the backing filesystem and C:. [Versioned configuration source](https://github.com/prometheus/prometheus/blob/v3.13.6/config/config.go) · [TSDB storage](https://prometheus.io/docs/prometheus/latest/storage/)

Grafana uses local SQLite, a provisioned datasource, and one seven-panel dashboard with a one-hour time range and a 60-second refresh. A five-minute range supplies multiple scrapes to each `rate()` calculation. Process CPU is shown in cores and process memory in resident bytes. [Grafana provisioning](https://grafana.com/docs/grafana/latest/administration/provisioning/)

The containers retain the images' unprivileged user identities, drop Linux capabilities, and request no new privileges. Mounts are limited to project configuration, project data, and the Grafana secret. Grafana disables anonymous access, self-registration, analytics reporting, update checks, and plugin preinstallation. Prometheus relies on loopback host publishing and the project network for access. Verify listeners before using either UI. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/) · [Grafana Docker configuration](https://grafana.com/docs/grafana/latest/setup-grafana/configure-docker/)
