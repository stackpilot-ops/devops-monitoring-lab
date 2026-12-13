# Validation Evidence

| Area | Observed result | Boundary |
| --- | --- | --- |
| Compose Prometheus on Docker Desktop | 30-minute stable run, healthy self-scrapes, positive ingestion, a new durable TSDB block, zero restarts and zero OOM kills | Compose Grafana completed configuration validation |
| Native Windows dashboard pilot | Authenticated Grafana, healthy Prometheus datasource and seven matching panel queries | The [verified dashboard capture](images/grafana-self-monitoring.png) predates the longer alerting run |
| Native Windows alerting and stability | 30m 19s, 61 observations, 427 panel comparisons and three authenticated observer renewals. Separate targeted checks observed pending, firing and resolved alerts, authenticated delivery, retry suppression and Alertmanager restart deduplication | Full-window browser refresh and an Alertmanager UI capture remain unverified |
| Ansible source checks on Windows | 17 Python tests with mocked target operations, 29 parsed configuration files and one no-socket receiver test | Local source checks |
| Linux controller CI on Ubuntu 24.04 x64 | Five playbook syntax checks, three inventory checks, 17 Python tests and one no-socket Node.js receiver test passed | Local fixtures and mocked target operations |

The dashboard image is 2061 × 1394 pixels. It shows the seven panels and loopback metric labels. Its SHA-256 is `f0976da811664db3e7fa8040cf2d6d7cfa38489889d4836c6953b06c72f559d3`. The gaps in the displayed time range are part of the original evidence.

Release-copy checks repeated locally on Windows include both Compose configuration profiles, the 17 Python tests, five Node receiver and lifecycle tests, and source checks across 29 YAML/JSON files. The workflow YAML and shell and bootstrap syntax were also checked.

## Linux controller CI

The [first GitHub Actions run](https://github.com/stackpilot-ops/devops-monitoring-lab/actions/runs/49147068009) passed on `main` at commit `2a9e42f5b6f3c5d1ee5d2231ce69818e67fe7642` in **43 seconds** end to end (36 seconds on the runner). The verified versions were **CPython 3.12.16**, **Ansible Core 2.21.6** and **Node.js 24.24.0**.

All nine locked Python wheels passed size and SHA-256 verification before offline installation. Check mode left no candidate file, and two normal renders were byte-identical. The deployment guard rejected the fixture inventory. Synthetic approval tests verified rejection for missing or stale approval and unresolved blockers, the expected marker for matching approval, and marker suppression in check mode. GitHub Actions reported zero warnings or errors.

The runner used network access to stage tools and wheels. Live Ubuntu systemd deployment, repeat-deploy idempotency, controlled reload and restart, invalid-configuration rejection, rollback, end-to-end Linux alert delivery and a subsequent clean soak remain pending. [Target acceptance runbook](../monitoring-ansible/docs/validation.md#3-authorized-isolated-systemd-target)
