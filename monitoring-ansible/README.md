# Linux monitoring with Ansible

This project implements an independent, single-target Ubuntu 24.04 LTS amd64 systemd profile for Prometheus, Grafana OSS, Alertmanager and the local webhook receiver. The [existing Windows pilot](../monitoring-lab-native/README.md) provides the behavior baseline. The [Compose lab](../monitoring-lab/README.md) has its own lifecycle.

The project is source and offline evidence. See the [validation summary](../docs/validation-summary.md) for the observed source checks and pending Linux validation. Package preparation, service starts and live tests require separate authorization.

| Start here | Content |
| --- | --- |
| [Architecture](docs/architecture.md) | Component ownership, trust boundary, approval plans and rollback |
| [Operator runbook](docs/operator-runbook.md) | Controller pin verification, inventory, SSH and Vault |
| [Validation runbook](docs/validation.md) | Exact offline commands and supervised lab acceptance |
| [Linux artifact lock](artifacts.lock.yml) | Upstream versions, URLs, sizes, digests and expected layout |
| [Controller lock](requirements-controller.lock) | Exact CPython and wheel metadata |

Use the complete repository checkout. The configuration role reads the shared dashboard, datasource, production rules and receiver by path. Public inventories are empty or local fixture-only. The guarded launcher accepts one enabled SSH alias from the protected operator inventory.
