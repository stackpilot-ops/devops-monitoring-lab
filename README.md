# DevOps Monitoring Lab

A loopback-only observability lab built around Prometheus, Grafana, Alertmanager, and a Node.js webhook receiver. It includes a Docker Compose profile, a validated native Windows profile, and an Ansible implementation for a future Ubuntu systemd deployment.

The native four-service run completed **30m 19s** of continuous observation with **61 successful samples**, **427 Grafana-to-Prometheus query comparisons**, and **three authenticated observer session renewals**.

![Seven-panel Prometheus self-monitoring dashboard captured in the authenticated native Windows Grafana pilot](docs/images/grafana-self-monitoring.png)

*The screenshot is from the earlier dashboard pilot. Its time range includes deliberately separate monitoring sessions.*

## Architecture

~~~mermaid
flowchart LR
    subgraph native["Native Windows profile · validated"]
        P["Prometheus · self-scrape and rules"]
        G["Grafana · dashboard and queries"]
        A["Alertmanager · routing and grouping"]
        W["Node.js webhook · authenticated receipts"]
        G -->|Loopback PromQL| P
        P -->|Rule alerts| A
        A -->|Authenticated HTTP| W
    end
    C["Compose profile · Prometheus runtime validated"] --> S["Shared dashboard"]
    S --> G
    S --> R["Ansible · local fixture rendering"]
    R -.-> L["Ubuntu 24.04 systemd target · live acceptance pending"]
~~~

Prometheus stores metrics in its local TSDB. Grafana reads Prometheus through a provisioned datasource. The native alert path groups notifications, authenticates webhook delivery, and records receipts with retry deduplication.

| Directory | Technologies and scope |
| --- | --- |
| [monitoring-lab](monitoring-lab/README.md) | Docker Compose, pinned Linux/amd64 container images, Prometheus and shared Grafana dashboard assets |
| [monitoring-lab-native](monitoring-lab-native/README.md) | Windows amd64, PowerShell and C# lifecycle controls, Prometheus 3.13.6, Grafana 13.3.2, Alertmanager 0.35.1 and Node.js |
| [monitoring-ansible](monitoring-ansible/README.md) | Ansible Core 2.21.6, CPython 3.12.16, Jinja templates, Ubuntu systemd unit generation and isolated controller fixtures |

## Run the lab checks

### Compose configuration

From the repository root, render and validate both Compose profiles with Docker Compose installed.

~~~bash
cd monitoring-lab
docker compose config --quiet
docker compose --profile grafana config --quiet
~~~

For an authorized local demonstration, follow the [Compose validation runbook](monitoring-lab/docs/validation.md). For native Windows package staging, credential setup, local listeners and shutdown, follow the [native runbook](monitoring-lab-native/docs/validation.md).

### Linux controller fixtures

Use Ubuntu 24.04 x64 with CPython 3.12.16 and Node.js 24.24.0. Python dependency staging uses only the publisher URLs, sizes and hashes in the checked-in lock. Once staged, the fixture suite works from the single local inventory alias and disposable scratch.

~~~bash
cd monitoring-ansible
python ../.github/scripts/bootstrap-controller.py .work/controller-wheels
bash ../.github/scripts/check-fixtures.sh
~~~

The [manual GitHub Actions workflow](.github/workflows/monitoring-fixtures.yml) runs the same commands with pinned action revisions. Hosted execution remains pending.

## Verified results and limitations

- **Compose on Docker Desktop** — Prometheus sustained a 30-minute observation with healthy self-scrapes and a durable TSDB block. The Compose Grafana setup was validated at configuration level.
- **Native Windows** — validated authenticated Grafana and datasource behavior, the alert lifecycle and authenticated webhook delivery, receiver retry suppression and behavioral Alertmanager restart deduplication.
- **Ansible source** — 17 Python tests with mocked target operations, 29 parsed configuration files, and a Node.js no-socket receiver test passed in the documented Windows source checks.
- **Pending** — Linux-hosted Ansible syntax, inventory and real fixture rendering acceptance. Live Linux systemd deployment, idempotency, controlled reloads and restarts, rollback, end-to-end alerts and soak require separate target validation. Continuous browser refresh over the Windows soak and an Alertmanager UI capture also remain pending.

See [validation evidence](docs/validation-summary.md) for what each result establishes.
