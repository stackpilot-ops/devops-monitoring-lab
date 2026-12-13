# Architecture and operating boundary

| Component | Unit and identity | Loopback |
| --- | --- | --- |
| Webhook | monitoring-webhook.service, mon-webhook | 127.0.0.1:19094 |
| Alertmanager | monitoring-alertmanager.service, mon-alertmanager | 127.0.0.1:9093 |
| Prometheus | monitoring-prometheus.service, mon-prometheus | 127.0.0.1:9090 |
| Grafana OSS | monitoring-grafana.service, mon-grafana | 127.0.0.1:3000 |

Startup proceeds down the table with health and ownership gates. Compensation stops affected services in reverse order, then restores the previous configuration and starts prior affected services in dependency order. A first-install failure can leave staged artifacts, the service identities and state directories for a reviewed retry. Enablement at boot, adoption of foreign installations, package migrations and credential rotations each need their own operational procedure.

The four service roles declare component definitions. The configuration role builds the candidate in controller memory. The lifecycle role enforces selection and platform assertions and calls the guarded target module. Its service handlers run synchronously inside one privileged transaction, held by a local nonblocking file lock, so Ansible task boundaries cannot release the lock midway through activation.

The target verifies exact archive lengths and digests before safe extraction into private staging. Executables are stored in content-addressed, versioned package directories under /opt/monitoring-ansible/packages. Each release has its own file manifest, configuration, units and binary links. /opt/monitoring-ansible/current switches atomically within one filesystem. Live systemd definitions are compared to their verified release copies. Journal and state records are written atomically with file and parent directory synchronization. Service data stays beneath /var/lib/monitoring-ansible. Linux credential files are under /etc/monitoring-ansible and separate from releases. Alertmanager credentials use bcrypt for incoming HTTP and file-based bearer authentication for receiver requests.

Previews produce allowlisted plan IDs, action names, resource readings and changed paths. The authorization token binds target alias and address, machine and boot identity, current and requested releases, file and unit state, observed listeners, artifact lock and resource policy. Approval covers bounded automatic compensation. New state or drift requires a new plan. Check mode skips the apply block and does not load the Vault. It may inspect the SSH target and installed configuration metadata. Stored secrets are used only for authorized active health and deployment checks.

Deployment only consumes a root-owned pre-seeded cache. Preflight rejects common distro packages, common installation paths, unknown project roots, unit overrides, drift and conflicting listeners. Its foreign-install check relies on known paths, systemd ownership and sockets. An operator must identify out-of-band binaries and workloads in nonstandard paths. No remote-access profile is implemented in this phase.

Prometheus keeps the validated scrape and evaluation intervals, query limits and retention. Alertmanager disables its cluster listener and keeps the local grouping, deduplication and 24-hour state retention. The receiver uses the existing bounded file store and single process. Linux future tests cover systemd restrictions, service-user permissions, binary layouts, reload metrics, duration under load, and the same-filesystem receipt rename behavior.
