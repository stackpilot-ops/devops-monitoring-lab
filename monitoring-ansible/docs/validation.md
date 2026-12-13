# Validation and acceptance

Use these commands only in separately authorized stages. Record exact controller and target versions, timestamps and sanitized result fields. Keep passwords, bearer tokens, raw responses and session cookies out of diagnostic output.

## 1. Linux controller offline

Use the locked controller described in the [operator runbook](operator-runbook.md). Run from monitoring-ansible.

~~~bash
export ANSIBLE_CONFIG="$PWD/ansible.cfg"
for play in playbooks/{preflight,deploy,validate,rollback,render-fixture}.yml; do
  .venv/bin/ansible-playbook -i inventories/offline/hosts.yml --syntax-check "$play" || exit
done
for environment in offline lab client-example; do
  .venv/bin/ansible-inventory -i "inventories/$environment/hosts.yml" --graph || exit
done
ansible-lint --version
ansible-lint --offline playbooks/ roles/
mkdir -p .work
.venv/bin/ansible-playbook -i inventories/offline/hosts.yml -l fixture \
  -e "monitoring_fixture_output=$PWD/.work/candidate.json" playbooks/render-fixture.yml
cp .work/candidate.json .work/candidate-first.json
.venv/bin/ansible-playbook -i inventories/offline/hosts.yml -l fixture \
  -e "monitoring_fixture_output=$PWD/.work/candidate.json" playbooks/render-fixture.yml
cmp .work/candidate-first.json .work/candidate.json
.venv/bin/python tests/test_engine.py
node --test tests/receiver-offline.test.mjs
~~~

Require zero syntax errors, an empty deployable group in each public SSH inventory, one local fixture host, identical candidate output and passing tests. Record and resolve lint findings. Fixtures leave the Vault and services alone.

## 2. Verify acquired Linux packages

Prefer an approved existing cache. For a separately authorized acquisition, fetch the exact locked publisher URLs into a private cache and verify every archive. Budget room for one expanded archive at a time. Run the same verifier on pre-seeded archives. The lock gate precedes any download.

~~~bash
umask 077
mkdir -p .work/archive-cache .work/layout
.venv/bin/python - <<'PY' > .work/archive-urls.txt
import json
from pathlib import Path
lock = json.loads(Path("artifacts.lock.yml").read_text())
for entry in lock["artifacts"].values():
    assert entry["status"] == "resolved" and entry["bytes"] > 0 and len(entry["sha256"]) == 64
    print(entry["filename"], entry["url"])
PY
while read -r filename url; do
  test -n "$filename" && test -n "$url" || exit 1
  test ! -e ".work/archive-cache/$filename" || continue
  curl --proto '=https' --proto-redir '=https' --location --fail --silent --show-error \
    --output ".work/archive-cache/$filename.partial" "$url" || exit
  mv -n -- ".work/archive-cache/$filename.partial" ".work/archive-cache/$filename" || exit
done < .work/archive-urls.txt
.venv/bin/python tools/verify-artifacts.py .work/archive-cache --scratch .work/layout
~~~

Verify the Node.js signed SHA-256 index and the Python release signature under approved publisher-key policy when using those sources. The GitHub archive digests come from the exact published assets, and the Grafana digest comes from its OSS release page. For the Node.js index, use the separately trusted release keyring.

~~~bash
curl --proto '=https' --proto-redir '=https' --location --fail --silent --show-error \
  --output .work/SHASUMS256.txt.asc https://nodejs.org/dist/v24.24.0/SHASUMS256.txt.asc
gpgv --keyring /approved/node-release-keys.gpg .work/SHASUMS256.txt.asc
~~~

Require four exact byte counts, digests and expected layout checks. Verify Linux version output from isolated staged binaries and record any unmet OS libraries without starting services. Run the six production rules through the retained compatible Linux promtool. Run the rule unit tests from their original relative source layout.

~~~bash
/approved/verified/promtool check rules ../monitoring-lab-native/config/prometheus/rules/alerting/prometheus-self.yml
(cd ../monitoring-lab-native/tests && /approved/verified/promtool test rules prometheus-alerts.test.yml)
~~~

## 3. Authorized isolated systemd target

Require Ubuntu 24.04 LTS amd64, Python 3, OpenSSH, iproute2 and systemd. Supply two vCPUs and preferably 4 GiB RAM. Maintain the 1,024 MiB Linux available-memory floor and 5 GiB free disk after the transaction reserves up to 2 GiB for an extraction plus its compressed archive. Also budget for the installed stack, its database growth and one previous release. Run capacity checks on every involved filesystem. A controller-only host needs approximately 0.5–1 GiB RAM for Ansible and one fork, plus 0.5–2 GiB on disk for tools and scratch and additional room if it handles archives. If any future run uses the Windows workstation as its host, apply the existing Windows admission and rollback thresholds as well.

After the verified archives are staged on the approved target, seed its root-owned cache. Run these target-side commands only after the staging and privilege step is approved.

~~~bash
sudo install -d -o root -g root -m 0755 /var/cache/monitoring-ansible
sudo install -o root -g root -m 0644 /approved/verified-archives/* /var/cache/monitoring-ansible/
sudo python3 tools/verify-artifacts.py /var/cache/monitoring-ansible
~~~

On the controller set a shell array for the exact authorized identity. Use the same inventory and limit for every change. Add --become-prompt if this controller requires an interactive sudo prompt.

~~~bash
target=(--inventory inventories/operator/hosts.yml --limit monitoring-sandbox)
.venv/bin/python tools/run.py preflight "${target[@]}"
.venv/bin/python tools/run.py deploy "${target[@]}" --check --diff
~~~

Check and diff mode must leave packages, staged releases, credentials, live units and service PIDs unchanged. The plan prints actions and changed paths without content. Copy only the observed plan ID into the shell variable after approving the exact plan, including bounded compensation. On the first real run require four starts in order with successful ownership, authenticated health, first-scrape and panel gates. The transaction verifies rendered systemd units with systemd-analyze before promoting the release.

~~~bash
.venv/bin/python tools/run.py deploy "${target[@]}" --approval "$APPROVED_PLAN_ID" \
  --vault-id monitoring-lab@prompt
.venv/bin/python tools/run.py validate "${target[@]}"
.venv/bin/python tools/run.py deploy "${target[@]}" --vault-id monitoring-lab@prompt
~~~

The second identical deploy must produce changed=0, with the same unit invocation IDs, config hashes and timestamps. On the target, capture allowlisted identity fields and validate installed units without displaying configuration content.

~~~bash
sudo systemd-analyze verify /etc/systemd/system/monitoring-{webhook,alertmanager,prometheus,grafana}.service
systemctl show -p MainPID -p InvocationID -p ActiveState -p NeedDaemonReload \
  monitoring-{webhook,alertmanager,prometheus,grafana}.service
~~~

## 4. Controlled changes and recovery

- For reload, set monitoring_lab_label to a different valid label in the private inventory, then repeat preflight and approved deploy. Require only a Prometheus reload, unchanged service invocation IDs, a newer successful reload metric and healthy self-scrape.
- For restart, change the Grafana unit description in the disposable test project's roles/monitoring_grafana/defaults/main.yml. Repeat preflight and approved deploy. Require a Grafana restart and a systemd daemon reload, with the other invocation IDs preserved.
- For pre-activation rejection, change the staged test project's roles/monitoring_config/templates/prometheus.yml.j2 scrape_interval to invalid-duration. Obtain a new plan and explicitly approve testing it. Require the candidate validator to fail before the live release, units or active PIDs change. Restore test candidate sources after each negative case.
- For post-activation failure, set the Grafana proxy whitelist in the isolated test candidate to 127.0.0.1:19090 while leaving the source URL at 127.0.0.1:9090. Apply with a fresh approved plan. If Grafana enforces the whitelist, the panel health gate should fail. Require a failed deploy result and recovery of the previous release, unit, panel health and data. A run without the intended fault is inconclusive.

For explicit rollback and interrupted-transaction recovery, obtain and approve the respective plans. Use --check on rollback to preview without activating changes.

~~~bash
.venv/bin/python tools/run.py preflight "${target[@]}" --change rollback
.venv/bin/python tools/run.py rollback "${target[@]}" --check
.venv/bin/python tools/run.py rollback "${target[@]}" --approval "$APPROVED_ROLLBACK_ID"
.venv/bin/python tools/run.py validate "${target[@]}"

# Only if an approved isolated drill left a recoverable journal.
.venv/bin/python tools/run.py preflight "${target[@]}" --change recover
.venv/bin/python tools/run.py rollback "${target[@]}" --change recover --approval "$APPROVED_RECOVERY_ID"
~~~

Require previous content and unit hashes, correct listener ownership, all four local health checks and preserved TSDB, Grafana access, Alertmanager state and receiver receipts. Preserve the journal and stop escalation if compensation cannot recover the previous state. A package downgrade and persistent data restore are separate approved operations.

## 5. Local alerting and continuous stability

On the isolated Linux target, stage the reviewed repository sources without operator inventory or secrets. With authorization for one additional temporary loopback Prometheus process, run the target-side alert drill. It exercises warning grouping, critical and fallback routes, observes pending and firing, and requires firing and resolved receipt sets. It uses a different port and private disposable TSDB, preserving deployed configuration. The drill retains sanitized receiver receipts. Allow approximately 11 minutes plus startup checks.

~~~bash
sudo python3 tests/linux-alert-drill.py --authorize isolated-local-alert-drill
~~~

For separate Alertmanager restart acceptance, use the same local-only synthetic scope, verify the existing notification log has flushed, record the first receipt and attempt counter, then obtain authorization for the verified Alertmanager unit restart below. Replay the already notified group and a fresh warning group within the configured repeat interval. Require one new Alertmanager webhook attempt for the positive control, no duplicate attempt for the original group, no delivery failures and resolved receipts for both. Receiver-only retry tests must establish one receipt from equivalent duplicate input separately. Linux behavioral replay is a pending supervised test procedure.

~~~bash
sudo systemctl restart monitoring-alertmanager.service
systemctl show -p ActiveState -p MainPID -p InvocationID monitoring-alertmanager.service
~~~

Retire the temporary process, verify the production six-rule inventory and confirm no active synthetic alerts. Then from the controller run the 30-minute clean soak using the authenticated observer.

~~~bash
.venv/bin/python tools/run.py validate "${target[@]}" --soak
~~~

Require at least 61 successful observations, 427 panel comparisons and three session renewals with no service identity change, no notification failures, no gap above 60 seconds and continuous resource admission. When authorized, obtain a stop plan and confirm reverse-order shutdown, clear listeners and preserved state. New durable Linux block and longer retention evidence need a separate time window.

~~~bash
.venv/bin/python tools/run.py preflight --inventory inventories/operator/hosts.yml --limit monitoring-sandbox --change stop
.venv/bin/python tools/run.py rollback --inventory inventories/operator/hosts.yml --limit monitoring-sandbox --change stop --approval "$APPROVED_STOP_ID"
~~~

For the outstanding native Windows work, separately authorize a supervised Brave run with browser-specific refresh evidence throughout the entire 30-minute window and a synthetic Alertmanager run with sanitized alert-card screenshots. Use the existing native checkpoints and operator-owned consoles. [Public validation summary](../../docs/validation-summary.md)
