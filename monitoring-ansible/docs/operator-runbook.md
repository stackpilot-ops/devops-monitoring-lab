# Operator runbook

Use these commands only in the environment and phase the operator has authorized. Start in the repository's monitoring-ansible directory on the Linux controller. Keep one Ansible fork. The runtime lock targets CPython 3.12.16 on Linux amd64 glibc. Prefer approved existing tooling or pre-seeded wheels. Controller setup and downloads are outside Phase 5B.1.

## Prepare an authorized controller

After confirming the interpreter version and provenance, create a private environment from verified wheel files. Each lock row includes the exact trusted publisher URL, byte length and digest. Fetch additional artifacts only after acquisition approval.

~~~bash
umask 077
python3.12 --version
python3.12 -m venv .venv
mkdir -p .work
.venv/bin/python - <<'PY' > .work/requirements-hashed.txt
import json
from pathlib import Path
lock = json.loads(Path("requirements-controller.lock").read_text())
assert lock["status"] == "resolved"
for row in lock["wheels"]:
    assert row["bytes"] > 0 and len(row["sha256"]) == 64
    print(row["name"] + "==" + row["version"] + " --hash=sha256:" + row["sha256"])
PY
.venv/bin/python -m pip install --no-index --only-binary=:all: --require-hashes \
  --find-links /approved/controller-wheel-cache -r .work/requirements-hashed.txt
.venv/bin/python -m pip check
.venv/bin/ansible-playbook --version
~~~

The CPython source record includes the Python.org checksum and HEAD byte length. Verify its publisher signature under operator trust policy before an approved build. Ansible Lint is an optional validation tool with a separate environment and dependency set. Use an already approved, version-recorded installation for that check. The runtime needs no external Ansible collections.

## Configure one private target

Create inventories/operator with mode 0700. Write inventories/operator/hosts.yml with mode 0600. The sample address is reserved for documentation. Replace the alias, address, user and private paths only after identifying the dedicated target.

~~~yaml
all:
  children:
    monitoring_linux:
      hosts:
        monitoring-sandbox:
          ansible_host: 192.0.2.10
          ansible_connection: ssh
          ansible_user: monitoringops
          ansible_ssh_private_key_file: /home/operator/.ssh/id_monitoring
          monitoring_known_hosts_file: /home/operator/.ssh/monitoring_known_hosts
          ansible_ssh_common_args: "-o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=/home/operator/.ssh/monitoring_known_hosts"
          monitoring_target_enabled: false
~~~

Confirm the host key fingerprint through the target console or trusted administrator. Populate the protected known-hosts file with the verified key and grant a dedicated target identity only the reviewed systemd, package and account management authority required by the deployment. The composite mutation module must run as root. The read-only module also elevates to check exact socket PIDs and file ownership. Prefer approval-scoped execution with account and host separation. A generic ability to run arbitrary Ansible modules as root is privileged access.

Verify the host key on the controller before enabling the host. A non-default SSH port would need a matching known-hosts key and inventory policy review.

~~~bash
chmod 0700 inventories/operator
chmod 0600 inventories/operator/hosts.yml /home/operator/.ssh/monitoring_known_hosts
ssh-keygen -F 192.0.2.10 -f /home/operator/.ssh/monitoring_known_hosts
~~~

Set monitoring_target_enabled to true on the one confirmed host. The launcher requires both the explicit inventory path and exact matching limit. It clears inherited ANSIBLE_* options and loads this project's strict SSH configuration. The playbook independently rejects a wrong inventory, disabled host, aggregate selection or unsupported platform.

## Supply the private Vault after approval

Use the [secret-free example](../inventories/lab/group_vars/monitoring_linux/vault.example.yml) for variable names. Create the encrypted file directly with Ansible Vault using a secured editor without swap or backup output. Fill in the distinct operator-provided values only in that editor. Keep the existing Windows credentials separate.

~~~bash
umask 077
.venv/bin/ansible-vault create --vault-id monitoring-lab@prompt inventories/operator/vault.yml
chmod 0600 inventories/operator/vault.yml
~~~

The Vault needs Prometheus and observer password/bcrypt pairs, a separate local receiver token, and distinct Grafana bootstrap password and encryption key. Use separate random values. Use bcrypt cost 12 through 14 and verify each password/hash pair before first use under the operator's secure procedure. The receiver expects a URL-safe bearer value of 32 to 128 characters. Use the same Linux Grafana key across restarts. Apply rejects a difference from established Linux credential files. The first-deployment approval covers their protected installation. Check mode and preflight use no Vault values. Rollback uses the established target files.

## Stop on recovery failures

The deploy play reports a plan before asking for a matching approval ID on a subsequent invocation. With that approval the transaction may activate the tested candidate and, if needed, restore its prior verified config and units. A successful restoration still reports a failed activation. A retained journal requires an explicit recovery plan. Do not remove the journal or replace data files. Preview and recover as documented in [validation](validation.md).
