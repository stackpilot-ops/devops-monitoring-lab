# Validation Evidence

| Area | Observed result | Boundary |
| --- | --- | --- |
| Compose Prometheus on Docker Desktop | 30-minute stable run, healthy self-scrapes, positive ingestion, a new durable TSDB block, zero restarts and zero OOM kills | Compose Grafana completed configuration validation |
| Native Windows dashboard pilot | Authenticated Grafana, healthy Prometheus datasource and seven matching panel queries | The [verified dashboard capture](images/grafana-self-monitoring.png) predates the longer alerting run |
| Native Windows alerting and stability | 30m 19s, 61 observations, 427 panel comparisons and three authenticated observer renewals. Separate targeted checks observed pending, firing and resolved alerts, authenticated delivery, retry suppression and Alertmanager restart deduplication | Full-window browser refresh and an Alertmanager UI capture remain unverified |
| Ansible source checks | 17 Python tests with mocked target operations, 29 parsed configuration files and one no-socket receiver test | These were Windows source checks. The hosted pinned Linux Ansible workflow and live Ubuntu systemd deployment remain pending |

The dashboard image is 2061 × 1394 pixels. It shows the seven panels and loopback metric labels. Its SHA-256 is `f0976da811664db3e7fa8040cf2d6d7cfa38489889d4836c6953b06c72f559d3`. The gaps in the displayed time range are part of the original evidence.

Release-copy checks repeated locally on Windows include both Compose configuration profiles, the 17 Python tests, five Node receiver and lifecycle tests, and source checks across 29 YAML/JSON files. The workflow YAML and shell and bootstrap syntax were also checked. The hosted job itself remains pending.

Linux target acceptance covers first deploy, changed=0 on repeat, controlled reload and restart, invalid-config rejection, rollback, end-to-end alert delivery, and a subsequent clean soak. [Target acceptance runbook](../monitoring-ansible/docs/validation.md#3-authorized-isolated-systemd-target)
