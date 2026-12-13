"""Portable tests of the transaction code, with no systemd or listeners."""

import importlib.util
import io
import json
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("monitoring_engine", ROOT / "module_utils/monitoring_engine.py")
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


def archive(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, kind in entries:
            item = tarfile.TarInfo(name)
            item.type = kind
            item.mode = 0o755
            if kind == tarfile.REGTYPE:
                item.size = 3
                tar.addfile(item, io.BytesIO(b"elf"))
            else:
                item.linkname = "/etc/passwd"
                tar.addfile(item)
    buffer.seek(0)
    return buffer


def fixture():
    lock = json.loads((ROOT / "artifacts.lock.yml").read_text())
    files = {f: f"content for {f}\n" for f in engine.CONFIG_FILES}
    units = {}
    for service, package in engine.PACKAGES.items():
        files[engine.unit_source(service)] = f"unit for {service}\n"
        units[service] = {"description": service, "package": package,
                          "executable": f"{package}/{engine.EXECUTABLES[service]}"}
    return lock, files, units


class ArchiveTests(unittest.TestCase):
    def test_extract_only_regular_files_and_ignore_unused_node_link(self):
        source = archive([("node/bin/node", tarfile.REGTYPE), ("node/bin/npm", tarfile.SYMTYPE)])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            engine.extract_archive(source, root, "node", ("bin/node",))
            self.assertEqual((root / "bin/node").read_bytes(), b"elf")
            self.assertFalse((root / "bin/npm").exists())

    def test_reject_unsafe_members(self):
        unsafe = [
            ("../escape", tarfile.REGTYPE), ("/root/escape", tarfile.REGTYPE),
            ("root/a/../../escape", tarfile.REGTYPE), (r"root\a", tarfile.REGTYPE),
            ("root/C:etc", tarfile.REGTYPE), ("other/a", tarfile.REGTYPE), ("root/link", tarfile.SYMTYPE),
            ("root/link", tarfile.LNKTYPE), ("root/device", tarfile.CHRTYPE),
        ]
        for entry in unsafe:
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as temp:
                with self.assertRaises(engine.GateError):
                    engine.extract_archive(archive([entry]), Path(temp), "root")
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(engine.GateError):
                engine.extract_archive(
                    archive([("root/a", tarfile.REGTYPE), ("root/a", tarfile.REGTYPE)]), Path(temp), "root",
                )


class PlanTests(unittest.TestCase):
    def test_project_python_sources_compile(self):
        for directory in ("library", "module_utils", "tools", "tests"):
            for path in (ROOT / directory).glob("*.py"):
                with self.subTest(path=path.name):
                    compile(path.read_text(encoding="utf-8"), str(path), "exec")

    def test_controller_lock_pins_exact_wheel_records(self):
        controller = json.loads((ROOT / "requirements-controller.lock").read_text())
        self.assertEqual(controller["status"], "resolved")
        self.assertEqual(controller["python"]["version"], "3.12.16")
        self.assertEqual(len(controller["wheels"]), 9)
        for item in controller["wheels"]:
            self.assertTrue(item["url"].endswith(item["filename"]))
            self.assertTrue(engine.HASH.fullmatch(item["sha256"]))
            self.assertGreater(item["bytes"], 0)

    def test_operator_inventory_rejects_empty_disabled_or_imprecise_target(self):
        select = runpy.run_path(str(ROOT / "tools/run.py"))["target_settings"]
        record = {"ansible_host": "sandbox.example.invalid", "monitoring_target_enabled": True}
        inventory = {"all": {"children": {"monitoring_linux": {"hosts": {"sandbox": record}}}}}
        self.assertIs(select(inventory, "sandbox"), record)
        for invalid in ("", "all:!sandbox", "*", "sandbox,other", "other"):
            with self.assertRaises(ValueError):
                select(inventory, invalid)
        record["monitoring_target_enabled"] = False
        with self.assertRaises(ValueError):
            select(inventory, "sandbox")
        with self.assertRaises(ValueError):
            select({}, "sandbox")

    def test_exact_publisher_records_and_unresolved_block(self):
        lock, _, _ = fixture()
        self.assertEqual(engine.locked_artifacts(lock)[1], [])
        lock["artifacts"]["grafana"]["sha256"] = None
        self.assertEqual(engine.locked_artifacts(lock)[1], ["unresolved-artifact-grafana"])
        lock["artifacts"]["grafana"]["url"] = "https://example.invalid/a"
        with self.assertRaisesRegex(engine.GateError, "invalid-artifact-origin"):
            engine.locked_artifacts(lock)

    def test_digest_determinism_and_service_change_classification(self):
        lock, files, units = fixture()
        artifacts, _ = engine.locked_artifacts(lock)
        same_id, before = engine.candidate(files, units, artifacts)
        ordered_differently = dict(reversed(list(files.items())))
        self.assertEqual(engine.candidate(ordered_differently, units, artifacts)[0], same_id)
        self.assertEqual(engine.service_actions(before, before), {})
        self.assertEqual(list(engine.service_actions(None, before)), list(engine.SERVICES))
        files["prometheus/prometheus.yml"] += "different"
        _, after = engine.candidate(files, units, artifacts)
        self.assertEqual(engine.service_actions(before, after), {"prometheus": "reload"})
        files[engine.unit_source("grafana")] += "different"
        _, after = engine.candidate(files, units, artifacts)
        self.assertEqual(engine.service_actions(before, after), {"prometheus": "reload", "grafana": "restart"})
        files["prometheus/rules/synthetic.yml"] = "forbidden"
        with self.assertRaisesRegex(engine.GateError, "unexpected-candidate-files"):
            engine.candidate(files, units, artifacts)

    def test_stale_approval_and_blockers(self):
        engine.approve({"blockers": [], "plan_id": "current"}, "current")
        for blockers, token in [([], ""), ([], "previous"), (["unresolved"], "current")]:
            with self.assertRaisesRegex(engine.GateError, "approval-or-prerequisite-failed"):
                engine.approve({"blockers": blockers, "plan_id": "current"}, token)

    def test_reject_unsupported_platform(self):
        with patch.object(engine.os, "uname", return_value=types.SimpleNamespace(machine="aarch64"), create=True):
            with patch.object(engine.Path, "read_text", return_value='ID=ubuntu\nVERSION_ID="24.04"\n'):
                with self.assertRaisesRegex(engine.GateError, "unsupported-platform"):
                    engine.require_platform()

    def test_owner_and_unexpected_bind_gates(self):
        services = ["webhook"]
        ports = {port: [] for port in (*engine.SERVICES.values(), 9094)}
        ports[19094] = [["tcp", "127.0.0.1", ["10"]]]
        states = {"webhook": {"ActiveState": "active", "MainPID": "10"}}
        engine.listener_gate(ports, states, services)
        for row in [["tcp", "127.0.0.1", ["11"]], ["tcp", "0.0.0.0", ["10"]]]:
            ports[19094] = [row]
            with self.assertRaisesRegex(engine.GateError, "foreign-or-incorrect-listener"):
                engine.listener_gate(ports, states, services)
        ports[9094] = [["udp", "127.0.0.1", ["10"]]]
        with self.assertRaisesRegex(engine.GateError, "unexpected-alertmanager-cluster-listener"):
            engine.listener_gate(ports, states, services)


class LifecycleTests(unittest.TestCase):
    def test_approved_shutdown_keeps_release_and_uses_reverse_order(self):
        plan = {"current": "current", "candidate": "current", "plan_id": "approved",
                "actions": {service: "stop" for service in engine.SERVICES}, "blockers": []}
        state = {"current": "current", "previous": "prior", "running": True}
        params = {"change": "stop", "approval": "approved"}
        ports = {port: [] for port in (*engine.SERVICES.values(), 9094)}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "journal.json").touch()
            with (
                patch.object(engine, "ROOT", root),
                patch.object(engine, "host_lock"),
                patch.object(engine, "make_plan", return_value=(plan, state, None)),
                patch.object(engine, "atomic_file") as write,
                patch.object(engine, "command") as command,
                patch.object(engine, "listeners", return_value=ports),
                patch.object(engine, "switch_pointer") as pointer,
                patch.object(engine, "sync_directory"),
            ):
                self.assertEqual(engine.apply(params), (True, {"status": "applied"}))
            self.assertEqual([call.args[0][2] for call in command.call_args_list],
                             [engine.unit_name(service) for service in reversed(engine.SERVICES)])
            self.assertEqual(json.loads(write.call_args.args[1]), {**state, "running": False})
            pointer.assert_not_called()

    def test_compensation_keeps_state_and_applies_inverse_order(self):
        params = {"memory_mib": 1024, "disk_gib": 5}
        actions = {service: "start" for service in engine.SERVICES}
        journal = {"old": "old", "new": "new", "actions": actions,
                   "previous_state": {"current": "old", "previous": None}}
        states = {"ActiveState": "active", "NeedDaemonReload": "no"}
        ports = {port: [] for port in (*engine.SERVICES.values(), 9094)}
        changed = []
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "journal.json").touch()
            with (
                patch.object(engine, "ROOT", root),
                patch.object(engine, "verify_release"),
                patch.object(engine, "inspect_units"),
                patch.object(engine, "unit_state", return_value=states),
                patch.object(engine, "listeners", return_value=ports),
                patch.object(engine, "command", side_effect=lambda args, *p, **kw: changed.append(args)),
                patch.object(engine, "switch_pointer") as pointer,
                patch.object(engine, "sync_units", return_value=True),
                patch.object(engine, "apply_service_actions") as starts,
                patch.object(engine, "verify_stack"),
                patch.object(engine, "sync_directory"),
                patch.object(engine, "atomic_file") as state_file,
            ):
                engine.compensate(journal, params)
            self.assertEqual(
                [cmd[2] for cmd in changed if cmd[1] == "stop"],
                [engine.unit_name(name) for name in reversed(engine.SERVICES)],
            )
            pointer.assert_called_once_with("old")
            self.assertEqual(list(starts.call_args.args[0]), list(engine.SERVICES))
            self.assertEqual(json.loads(state_file.call_args.args[1]), journal["previous_state"])
            self.assertFalse((root / "journal.json").exists())

    def test_rollback_does_not_clear_journal_when_health_fails(self):
        journal = {"old": "old", "new": "new", "actions": {}, "previous_state": {}}
        states = {"ActiveState": "inactive", "NeedDaemonReload": "no"}
        ports = {port: [] for port in (*engine.SERVICES.values(), 9094)}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "journal.json"
            path.touch()
            with (
                patch.object(engine, "ROOT", root),
                patch.object(engine, "verify_release"),
                patch.object(engine, "inspect_units"),
                patch.object(engine, "unit_state", return_value=states),
                patch.object(engine, "listeners", return_value=ports),
                patch.object(engine, "switch_pointer"),
                patch.object(engine, "sync_units", return_value=False),
                patch.object(engine, "apply_service_actions"),
                patch.object(engine, "verify_stack", side_effect=engine.GateError("fixture-health-failed")),
                patch.object(engine, "atomic_file") as state_file,
            ):
                with self.assertRaises(engine.GateError):
                    engine.compensate(journal, {})
                state_file.assert_not_called()
                self.assertTrue(path.exists())

    def test_prometheus_startup_pending_then_two_fresh_scrapes(self):
        target = {
            "labels": {"job": "prometheus", "instance": "127.0.0.1:9090"},
            "scrapePool": "prometheus", "discoveredLabels": {"__address__": "127.0.0.1:9090"},
            "scrapeUrl": "http://127.0.0.1:9090/metrics", "lastError": "",
        }
        iterations = iter([[], [{**target, "health": "unknown"}],
                           [{**target, "health": "up", "lastScrape": "1970-01-01T00:01:40Z"}],
                           [{**target, "health": "up", "lastScrape": "1970-01-01T00:02:40Z"}]])

        def fake_http(path, service):
            if path.startswith("/api"):
                return engine.encoded({"data": {"activeTargets": next(iterations), "droppedTargets": []}})
            return b"ready"

        with (
            patch.object(engine, "http", side_effect=fake_http),
            patch.object(engine, "prometheus_query", return_value=[{"value": [170, "32"]}]),
            patch.object(engine.time, "time", return_value=170),
            patch.object(engine.time, "monotonic", return_value=1),
            patch.object(engine.time, "sleep") as pause,
        ):
            engine.prometheus_health(True, deadline=240, after=90)
            self.assertEqual(pause.call_count, 3)

    def test_runtime_unexpected_target_fails_without_wait(self):
        with (
            patch.object(engine, "http", return_value=engine.encoded({"data": {
                "activeTargets": [], "droppedTargets": [{"fixture": 1}],
            }})),
            patch.object(engine.time, "sleep") as pause,
        ):
            with self.assertRaisesRegex(engine.GateError, "unexpected-prometheus-inventory"):
                engine.prometheus_health()
            pause.assert_not_called()


class ModuleTests(unittest.TestCase):
    def invoke(self, params, *, check, failure=None):
        params = {"action": "apply", "target": "fixture", "host": "fixture.invalid",
                  "credentials": None, **params}
        result = {}

        def module_factory(**kwargs):
            self.assertTrue(kwargs["supports_check_mode"])
            self.assertTrue(kwargs["argument_spec"]["credentials"]["no_log"])
            return types.SimpleNamespace(params=params, check_mode=check, exit_json=result.update,
                                         fail_json=lambda **value: result.update(value))

        fake_basic = types.SimpleNamespace(AnsibleModule=module_factory)
        modules = {"ansible": types.ModuleType("ansible"), "ansible.module_utils": types.SimpleNamespace(
            monitoring_engine=engine,
        ), "ansible.module_utils.basic": fake_basic}
        with (
            patch.dict(sys.modules, modules),
            patch.object(engine.os, "geteuid", return_value=0, create=True),
            patch.object(engine, "require_platform"),
            patch.object(engine, "apply", side_effect=failure) as mutation,
            patch.object(engine, "make_plan", return_value=({"status": "planned"}, {}, None)) as plan,
        ):
            runpy.run_path(str(ROOT / "library/monitoring_transaction.py"), run_name="__main__")
            return result, mutation.call_count, plan.call_count

    def test_check_mode_does_not_call_apply_and_rejects_credentials(self):
        summary, mutation, plan = self.invoke({}, check=True)
        self.assertEqual((summary["changed"], mutation, plan), (False, 0, 1))
        summary, mutation, plan = self.invoke({"credentials": {"secret": "SYNTHETIC"}}, check=True)
        self.assertEqual((summary["msg"], mutation, plan), ("credentials-forbidden-in-read-only-mode", 0, 0))

    def test_raw_failures_do_not_leak_synthetic_secret(self):
        summary, mutation, _ = self.invoke({}, check=False, failure=RuntimeError("SYNTHETIC_SECRET_VALUE"))
        self.assertEqual(mutation, 1)
        self.assertEqual(summary["msg"], "monitoring-transaction-error")
        self.assertNotIn("SYNTHETIC", json.dumps(summary))


if __name__ == "__main__":
    loader = unittest.defaultTestLoader
    classes = (ArchiveTests, PlanTests, LifecycleTests, ModuleTests)
    suite = unittest.TestSuite(loader.loadTestsFromTestCase(test_case) for test_case in classes)
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
