#!/usr/bin/env python3
"""Future supervised test using a disposable loopback Prometheus process."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import tempfile
import time
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "module_utils"))
import monitoring_engine as engine


PORT = 19090
RULE_FIXTURE = ROOT.parent / "monitoring-lab-native/config/prometheus/synthetic-alerts.yml.template"
PASS_FILE = engine.KEYS / "prometheus/alertmanager-password"
RECEIPTS = engine.DATA / "webhook/notifications.json"


def receipt_groups(events, fingerprints):
    results = {}
    for event in events:
        selected = {alert["fingerprint"] for alert in event["alerts"]}
        route = event["route"]
        if route in fingerprints and selected.intersection(fingerprints[route]):
            key = route, event["status"]
            results.setdefault(key, []).append(selected)
    return results


def test_config():
    return f"""global:
  evaluation_interval: 15s
  external_labels:
    lab: linux-alert-drill
rule_files:
  - synthetic.yml
alerting:
  alertmanagers:
    - api_version: v2
      follow_redirects: false
      basic_auth:
        username: prometheus
        password_file: '{PASS_FILE}'
      static_configs:
        - targets: ['127.0.0.1:9093']
"""


def collect(child, label, params, timeout):
    pending = firing = False
    expected = {"warning": set(), "critical": set(), "unclassified": set()}
    name_route = {"Phase4BSyntheticWarning": "warning", "Phase4BSyntheticCritical": "critical",
                  "Phase4BSyntheticUnclassified": "unclassified"}
    admin = {"Authorization": engine.basic_auth("observer", engine.KEYS / "alertmanager/observer-password")}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), engine.NoRedirect())
    deadline = time.monotonic() + timeout
    session = None
    while time.monotonic() < deadline:
        engine.require(child.poll() is None, "synthetic-prometheus-exited")
        sockets = engine.command(["ss", "-H", "-ltnp", "sport", "=", f":{PORT}"], "drill-inspection-failed")
        if not sockets.strip():
            time.sleep(2)
            continue
        rows = sockets.splitlines()
        engine.require(len(rows) == 1 and rows[0].split()[3] == f"127.0.0.1:{PORT}"
                       and set(re.findall(r"pid=(\d+)", rows[0])) == {str(child.pid)},
                       "drill-listener-ownership-failed")
        session, _, _ = engine.verify_stack(params, session=session)
        with opener.open(f"http://127.0.0.1:{PORT}/api/v1/rules", timeout=5) as response:
            groups = json.load(response)["data"]["groups"]
        if not groups:
            time.sleep(2)
            continue
        engine.require(len(groups) == 1, "unexpected-drill-rule-groups")
        rules = groups[0]["rules"]
        pending = pending or any(rule["state"] == "pending" for rule in rules)
        firing = firing or any(rule["state"] == "firing" for rule in rules)
        alerts = json.loads(engine.http("/api/v2/alerts", "alertmanager", admin))
        for alert in alerts:
            labels = alert["labels"]
            if labels.get("synthetic") == label:
                expected[name_route[labels["alertname"]]].add(alert["fingerprint"])
        if [len(fingerprints) for fingerprints in expected.values()] == [2, 1, 1] and RECEIPTS.is_file():
            events = json.loads(RECEIPTS.read_bytes())
            actual = receipt_groups(events, expected)
            if all((route, status) in actual for route in expected for status in ("firing", "resolved")):
                engine.require(pending and firing, "drill-rule-states-missing")
                for (route, _), groups in actual.items():
                    engine.require(groups == [expected[route]], "drill-grouping-or-deduplication-failed")
                return {"pending": pending, "firing": firing, "routes": 3, "firing_receipts": 3, "resolved_receipts": 3}
        time.sleep(5)
    raise engine.GateError("drill-timed-out")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorize", required=True, choices=["isolated-local-alert-drill"])
    args = parser.parse_args()
    engine.require(args.authorize and os.geteuid() == 0, "drill-requires-authorized-root")
    engine.require_platform()
    params = {"memory_mib": 1024, "disk_gib": 5, "observation_seconds": 0}
    with engine.host_lock():
        engine.validate(params)
        engine.require(not engine.command(["ss", "-H", "-ltnp", "sport", "=", f":{PORT}"],
                                          "drill-port-check-failed").strip(), "drill-port-already-bound")
        user = pwd.getpwnam("mon-prometheus")
        binaries = engine.ROOT / "current/bin/prometheus"
        with tempfile.TemporaryDirectory(prefix="monitoring-alert-drill-", dir="/var/tmp") as temp:
            area = Path(temp)
            label = area.name
            rules = RULE_FIXTURE.read_text().replace("@@EXPIRY@@", str(int(time.time()) + 240))
            rules = rules.replace("interval: 60s", "interval: 15s").replace("synthetic: phase4b", "synthetic: " + label)
            for name, contents in {"synthetic.yml": rules, "prometheus.yml": test_config()}.items():
                path = area / name
                path.write_text(contents)
                path.chmod(0o644)
            os.chown(area, user.pw_uid, user.pw_gid)
            engine.command([str(binaries / "promtool"), "check", "config", str(area / "prometheus.yml")],
                           "drill-config-invalid")
            child = subprocess.Popen(
                [str(binaries / "prometheus"), "--config.file=" + str(area / "prometheus.yml"),
                 "--storage.tsdb.path=" + str(area / "tsdb"), f"--web.listen-address=127.0.0.1:{PORT}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=area,
                user=user.pw_uid, group=user.pw_gid, extra_groups=[], umask=0o077,
            )
            try:
                outcome = collect(child, label, params, 660)
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        with contextlib.suppress(subprocess.TimeoutExpired):
                            child.wait(timeout=5)
        print(json.dumps(outcome, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except engine.GateError as error:
        raise SystemExit(str(error)) from None
    except Exception:
        raise SystemExit("linux-alert-drill-failed") from None
