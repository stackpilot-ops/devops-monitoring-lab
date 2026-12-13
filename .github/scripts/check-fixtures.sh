#!/usr/bin/env bash
set -euo pipefail
umask 077

mkdir -p .work
scratch=$(mktemp -d "$PWD/.work/fixture-ci.XXXXXX")
candidate="$PWD/.work/candidate.json"
if [[ -e "$candidate" || -L "$candidate" ]]; then
  printf '%s\n' 'Move the existing .work/candidate.json before running the fixture suite.' >&2
  exit 1
fi
trap 'rm -f -- "$candidate"' EXIT

export ANSIBLE_CONFIG="$PWD/ansible.cfg"
export ANSIBLE_HOME="$scratch/ansible-home"
export ANSIBLE_COLLECTIONS_PATH="$scratch/collections"
export ANSIBLE_FORKS=1
export ANSIBLE_NOCOLOR=1

py=.venv/bin/python
playbook=.venv/bin/ansible-playbook
inventory=.venv/bin/ansible-inventory
fixture=(-i inventories/offline/hosts.yml -c local -l fixture)

"$py" - <<'PY'
from importlib.metadata import version
import json
from pathlib import Path
import platform

lock = json.loads(Path("requirements-controller.lock").read_text(encoding="utf-8"))
assert platform.python_version() == lock["python"]["version"]
for wheel in lock["wheels"]:
    assert version(wheel["name"]) == wheel["version"], wheel["name"]
PY
test "$(node --version)" = v24.24.0

for name in preflight deploy validate rollback render-fixture; do
  "$playbook" -i inventories/offline/hosts.yml --syntax-check "playbooks/$name.yml"
done
for name in offline lab client-example; do
  "$inventory" -i "inventories/$name/hosts.yml" --list > "$scratch/$name.json"
done
"$py" - "$scratch" <<'PY'
import json
from pathlib import Path
import sys

scratch = Path(sys.argv[1])
for name in ("offline", "lab", "client-example"):
    model = json.loads((scratch / f"{name}.json").read_text())
    hostvars = model["_meta"]["hostvars"]
    if name == "offline":
        assert model["monitoring_offline"]["hosts"] == ["fixture"]
        assert set(hostvars) == {"fixture"}
        assert hostvars["fixture"]["ansible_connection"] == "local"
    else:
        assert not model.get("monitoring_linux", {}).get("hosts")
        assert not hostvars
PY

render=("$playbook" "${fixture[@]}" -e "monitoring_fixture_output=$candidate" playbooks/render-fixture.yml)
"${render[@]}" --check --diff
test ! -e "$candidate"
"${render[@]}"
cp "$candidate" "$scratch/first.json"
"${render[@]}"
cmp "$scratch/first.json" "$candidate"

if "$playbook" "${fixture[@]}" --check playbooks/deploy.yml > "$scratch/target-rejection.log" 2>&1; then
  printf '%s\n' 'Unsafe fixture inventory was accepted.' >&2
  exit 1
fi
grep -Fq 'Supply the private operator inventory' "$scratch/target-rejection.log"

"$py" - "$scratch/approval.yml" <<'PY'
from pathlib import Path
import sys
import yaml

tasks = yaml.safe_load(Path("roles/monitoring_lifecycle/tasks/main.yml").read_text())
guard = next(task for task in tasks if task["name"] == "Require plan approval and resolved deployment prerequisites")
activation = next(task for task in tasks if task["name"] == "Run the guarded host transaction and its service handlers")
fixture = [{
    "name": "Check the approval gate with no target activation",
    "hosts": "fixture",
    "connection": "local",
    "gather_facts": False,
    "vars": {
        "monitoring_action": "apply",
        "monitoring_approval": "",
        "fixture_blockers": [],
        "monitoring_inspection": {
            "summary": {
                "plan_id": "synthetic-plan",
                "blockers": "{{ fixture_blockers }}",
                "actions": ["start"],
            },
        },
    },
    "tasks": [
        guard,
        {
            "name": "Mark synthetic approval",
            "ansible.builtin.debug": {"msg": "FIXTURE_ACTIVATION_GATE_REACHED"},
            "when": activation["when"],
        },
    ],
}]
Path(sys.argv[1]).write_text(yaml.safe_dump(fixture, sort_keys=False), encoding="utf-8")
PY

approval=("$playbook" "${fixture[@]}" "$scratch/approval.yml")
for payload in '{}' '{"monitoring_approval":"synthetic-stale"}' \
  '{"monitoring_approval":"synthetic-plan","fixture_blockers":["fixture-only-blocker"]}'; do
  if "${approval[@]}" -e "$payload" > "$scratch/approval-rejection.log" 2>&1; then
    printf '%s\n' 'Unsafe synthetic approval was accepted.' >&2
    exit 1
  fi
  grep -Fq 'Review the printed plan, resolve its blockers' "$scratch/approval-rejection.log"
done
"${approval[@]}" -e '{"monitoring_approval":"synthetic-plan"}' > "$scratch/approval-positive.log"
grep -Fq 'FIXTURE_ACTIVATION_GATE_REACHED' "$scratch/approval-positive.log"
"${approval[@]}" --check -e '{"monitoring_approval":"synthetic-stale"}' > "$scratch/approval-check.log"
if grep -Fq 'FIXTURE_ACTIVATION_GATE_REACHED' "$scratch/approval-check.log"; then
  printf '%s\n' 'Synthetic activation ran in check mode.' >&2
  exit 1
fi

"$py" tests/test_engine.py
node --test tests/receiver-offline.test.mjs
