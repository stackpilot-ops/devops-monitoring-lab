# DevOps Monitoring Lab

[![Monitoring fixtures on main](https://github.com/stackpilot-ops/devops-monitoring-lab/actions/workflows/monitoring-fixtures.yml/badge.svg?branch=main&event=workflow_dispatch)](https://github.com/stackpilot-ops/devops-monitoring-lab/actions/workflows/monitoring-fixtures.yml)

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

Use Ubuntu 24.04 x64 with CPython 3.12.16 and Node.js 24.24.0. The dependency lock pins Ansible Core 2.21.6. Python dependency staging uses only the publisher URLs, sizes and hashes in the checked-in lock. Once staged, the fixture suite works from the single local inventory alias and disposable scratch.

~~~bash
cd monitoring-ansible
python ../.github/scripts/bootstrap-controller.py .work/controller-wheels
bash ../.github/scripts/check-fixtures.sh
~~~

The [manual GitHub Actions workflow](.github/workflows/monitoring-fixtures.yml) runs the same commands with pinned action revisions.

## Verified results and limitations

- **Compose on Docker Desktop** — Prometheus sustained a 30-minute observation with healthy self-scrapes and a durable TSDB block. The Compose Grafana setup was validated at configuration level.
- **Native Windows** — validated authenticated Grafana and datasource behavior, the alert lifecycle and authenticated webhook delivery, receiver retry suppression and behavioral Alertmanager restart deduplication.
- **Ansible source** — 17 Python tests with mocked target operations, 29 parsed configuration files, and a Node.js no-socket receiver test passed in the documented Windows source checks.
- **Linux controller CI** — Ubuntu 24.04 x64 ran CPython 3.12.16, Ansible Core 2.21.6 and Node.js 24.24.0. All five playbook syntax checks, three inventory checks, 17 Python tests and one no-socket Node.js receiver test passed. The fixture also verified repeatable rendering and deployment approval guards. The [first hosted run](https://github.com/stackpilot-ops/devops-monitoring-lab/actions/runs/49147068009) completed in **43 seconds**.
- **Pending live validation** — Ubuntu systemd deployment, target idempotency, controlled reloads and restarts, invalid-configuration rejection, rollback, end-to-end Linux alert delivery and a sustained Linux soak require separate target validation. Continuous browser refresh over the Windows soak and an Alertmanager UI capture also remain pending.

See [validation evidence](docs/validation-summary.md) for what each result establishes.
