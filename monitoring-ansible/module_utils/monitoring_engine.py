"""Host-side package, release and lifecycle transaction for the Linux lab."""

import base64
import contextlib
from datetime import datetime
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import fcntl
except ImportError:  # Archive and transaction unit tests can run on Windows.
    fcntl = None


ROOT = Path("/opt/monitoring-ansible")
DATA = Path("/var/lib/monitoring-ansible")
KEYS = Path("/etc/monitoring-ansible")
CACHE = Path("/var/cache/monitoring-ansible")
SYSTEMD = Path("/etc/systemd/system")
SERVICES = {"webhook": 19094, "alertmanager": 9093, "prometheus": 9090, "grafana": 3000}
PACKAGES = {"webhook": "node", "alertmanager": "alertmanager", "prometheus": "prometheus", "grafana": "grafana"}
EXECUTABLES = {
    "webhook": "bin/node", "alertmanager": "alertmanager",
    "prometheus": "prometheus", "grafana": "bin/grafana",
}
HOSTS = {"nodejs.org", "dl.grafana.com", "github.com"}
CONFIG_FILES = {
    "webhook/alert-webhook.mjs",
    "alertmanager/alertmanager.yml",
    "prometheus/prometheus.yml",
    "prometheus/rules/prometheus-self.yml",
    "grafana/grafana.ini",
    "grafana/provisioning/datasources/prometheus.yml",
    "grafana/provisioning/dashboards/self-monitoring.yml",
    "grafana/dashboards/prometheus-self-monitoring.json",
}
SECRET_ITEMS = {
    "prometheus/alertmanager-password": ("prometheus", "prometheus"),
    "alertmanager/observer-password": ("observer", "alertmanager"),
    "alertmanager/webhook-token": ("webhook", "alertmanager"),
    "webhook/token": ("webhook", "webhook"),
    "grafana/admin-password": ("grafana_admin", "grafana"),
    "grafana/secret-key": ("grafana_key", "grafana"),
}
HASH = re.compile(r"[0-9a-f]{64}")
SAFE_SEGMENT = re.compile(r"[A-Za-z0-9_.@+-]+")
MIB = 1024 ** 2
GIB = 1024 ** 3


class GateError(Exception):
    """Error carrying a fixed, sanitized status code."""


def require(condition, code):
    if not condition:
        raise GateError(code)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_json(path, default=None):
    if not path.exists() and not path.is_symlink():
        return default
    require(root_file(path), "unsafe-managed-metadata")
    return json.loads(path.read_bytes())


def root_file(path):
    return (
        not path.is_symlink() and path.is_file() and path.stat().st_uid == 0
        and not path.stat().st_mode & 0o022 and path.stat().st_nlink == 1
    )


def root_dir(path):
    require(
        not path.is_symlink() and path.is_dir() and path.stat().st_uid == 0
        and not path.stat().st_mode & 0o022,
        "unsafe-managed-directory",
    )


def atomic_file(path, contents, mode=0o600, gid=0):
    fd, temp = tempfile.mkstemp(prefix=".monitoring-", dir=path.parent)
    with contextlib.ExitStack() as cleanup:
        cleanup.callback(Path(temp).unlink, missing_ok=True)
        with os.fdopen(fd, "wb") as stream:
            stream.write(contents)
            os.fchown(stream.fileno(), 0, gid)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        sync_directory(path.parent)


def sync_directory(path):
    descriptor = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def command(args, code, timeout=45):
    result = subprocess.run(
        args, check=False, capture_output=True, text=True, timeout=timeout,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
    )
    require(result.returncode == 0, code)
    return result.stdout


def safe_parts(value):
    parts = value.rstrip("/").split("/")
    require(all(p not in {"", ".", ".."} and not re.search(r"[\x00-\x1f\\:]", p) for p in parts),
            "unsafe-archive-path")
    return tuple(parts)


def locked_artifacts(record):
    require(record.get("schema") == 1 and record.get("platform") == "linux-amd64", "invalid-artifact-platform")
    artifacts = record.get("artifacts", {})
    require(set(artifacts) == set(PACKAGES.values()), "invalid-artifact-set")
    blockers = []
    for name, item in artifacts.items():
        url = urllib.parse.urlsplit(item["url"])
        require(url.scheme == "https" and url.netloc in HOSTS and not url.query and not url.fragment,
                "invalid-artifact-origin")
        require(url.path.split("/")[-1] == item["filename"] and SAFE_SEGMENT.fullmatch(item["filename"]),
                "invalid-artifact-filename")
        require(re.fullmatch(r"\d+\.\d+\.\d+", item["version"]), "invalid-artifact-version")
        require(all(safe_parts(p) for p in item["executables"]), "invalid-executable-layout")
        require(item["archive_root"] is None or len(safe_parts(item["archive_root"])) == 1,
                "invalid-artifact-layout")
        if not (item["status"] == "resolved" and type(item["bytes"]) is int
                and 0 < item["bytes"] <= GIB and HASH.fullmatch(item["sha256"] or "")
                and item["archive_root"]):
            blockers.append("unresolved-artifact-" + name)
    return artifacts, sorted(blockers)


def extract_archive(stream, destination, archive_root, selected=()):
    """Extract only normal files and directories into an empty private tree."""
    seen = set()
    expanded = 0
    require(not any(destination.iterdir()), "nonempty-extraction-directory")
    with tarfile.open(fileobj=stream, mode="r|*") as archive:
        for member in archive:
            parts = safe_parts(member.name)
            require(parts[0] == archive_root and parts not in seen and len(seen) < 100000,
                    "unexpected-archive-layout")
            seen.add(parts)
            expanded += member.size
            require(0 <= member.size <= GIB and expanded <= 2 * GIB, "archive-expansion-limit")
            relative = "/".join(parts[1:])
            if selected and relative not in selected:
                # Node distributions also ship npm symlinks. No unused entry is materialized.
                continue
            require(member.isfile() or member.isdir(), "unsafe-archive-member")
            target = destination.joinpath(*parts[1:])
            if member.isdir():
                target.mkdir(mode=0o755, parents=True, exist_ok=True)
                continue
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            with archive.extractfile(member) as source, target.open("xb") as output:
                shutil.copyfileobj(source, output, length=MIB)
                output.flush()
                os.fsync(output.fileno())
            target.chmod(0o755 if member.mode & 0o111 else 0o644)


def unit_name(service):
    return f"monitoring-{service}.service"


def unit_file(service):
    return SYSTEMD / unit_name(service)


def unit_source(service):
    return f"{service}/{unit_name(service)}"


def candidate(files, units, artifacts):
    require(set(units) == set(SERVICES) and set(files) == CONFIG_FILES | {unit_source(s) for s in SERVICES},
            "unexpected-candidate-files")
    hashes = {}
    for name, content in files.items():
        require(isinstance(content, str) and len(content) <= 2 * MIB and "\x00" not in content,
                "invalid-candidate-file")
        hashes[name] = digest(content.encode())
    for service, spec in units.items():
        require(spec["package"] == PACKAGES[service]
                and spec["executable"] == f"{PACKAGES[service]}/{EXECUTABLES[service]}",
                "invalid-component-layout")
        require(re.fullmatch(r"[A-Za-z0-9 ._-]{1,120}", spec["description"]), "invalid-unit-description")
    manifest = {
        "files": hashes,
        "packages": {name: {"version": item["version"], "sha256": item["sha256"],
                            "executables": item["executables"]} for name, item in artifacts.items()},
    }
    return digest(encoded(manifest)), manifest


def service_actions(old, new):
    actions = {}
    for service in SERVICES:
        if old is None:
            actions[service] = "start"
            continue
        package = PACKAGES[service]
        if old["packages"][package] != new["packages"][package] or (
            old["files"][unit_source(service)] != new["files"][unit_source(service)]
        ):
            actions[service] = "restart"
            continue
        changed = any(
            old["files"].get(name) != sha for name, sha in new["files"].items()
            if name.startswith(service + "/")
        )
        if changed:
            actions[service] = "reload" if service in {"prometheus", "alertmanager"} else "restart"
    return actions


def approve(plan, token):
    require(not plan["blockers"] and plan["plan_id"] == token, "approval-or-prerequisite-failed")


def recovery_order(actions):
    return [service for service in reversed(SERVICES) if service in actions]


def package_dir(name, entry):
    require(name in PACKAGES.values() and re.fullmatch(r"\d+\.\d+\.\d+", entry["version"])
            and HASH.fullmatch(entry["sha256"] or ""), "invalid-package-pointer")
    return ROOT / "packages" / f'{name}-{entry["version"]}-{entry["sha256"]}'


def tree_hashes(path):
    results = {}
    for child in sorted(path.rglob("*")):
        if child.is_dir() and not child.is_symlink():
            root_dir(child)
            continue
        require(root_file(child), "unexpected-package-path")
        results[child.relative_to(path).as_posix()] = file_hash(child)
    return results


def verify_package(name, entry):
    path = package_dir(name, entry)
    root_dir(path)
    declared = read_json(path / "manifest.json")
    require(declared is not None, "missing-package-manifest")
    root_dir(path / "files")
    require(declared == tree_hashes(path / "files"), "installed-package-drift")
    for executable in entry["executables"]:
        require(safe_parts(executable) and os.access(path / "files" / executable, os.X_OK)
                and executable in declared, "missing-package-executable")
    return path / "files"


def install_package(name, item):
    path = package_dir(name, item)
    if path.exists() or path.is_symlink():
        return verify_package(name, item)
    root_dir(CACHE)
    archive_path = CACHE / item["filename"]
    require(root_file(archive_path), "missing-or-unsafe-cache-file")
    with tempfile.TemporaryDirectory(prefix=".package-", dir=path.parent) as temp:
        staged = Path(temp)
        unpacked = staged / "files"
        unpacked.mkdir()
        with archive_path.open("rb") as original, tempfile.TemporaryFile(dir=staged) as verified:
            hasher = hashlib.sha256()
            total = 0
            for block in iter(lambda: original.read(MIB), b""):
                total += len(block)
                require(total <= item["bytes"], "artifact-size-failed")
                hasher.update(block)
                verified.write(block)
            require(total == item["bytes"] and hasher.hexdigest() == item["sha256"], "artifact-integrity-failed")
            verified.seek(0)
            selected = ("bin/node",) if name == "node" else ()
            extract_archive(verified, unpacked, item["archive_root"], selected)
        unpacked.chmod(0o755)
        for directory in (child for child in unpacked.rglob("*") if child.is_dir()):
            directory.chmod(0o755)
            sync_directory(directory)
        sync_directory(unpacked)
        hashes = tree_hashes(unpacked)
        for executable in item["executables"]:
            require(executable in hashes and os.access(unpacked / executable, os.X_OK), "missing-package-executable")
        atomic_file(staged / "manifest.json", encoded(hashes))
        staged.chmod(0o755)
        os.rename(staged, path)
        sync_directory(path.parent)
    return path / "files"


def release_path(release_id):
    require(isinstance(release_id, str) and HASH.fullmatch(release_id), "invalid-release-pointer")
    return ROOT / "releases" / release_id


def verify_release(release_id):
    path = release_path(release_id)
    root_dir(path)
    manifest = read_json(path / "manifest.json")
    require(manifest and digest(encoded(manifest)) == release_id, "release-manifest-drift")
    require(set(manifest["files"]) == CONFIG_FILES | {unit_source(s) for s in SERVICES}, "invalid-release-layout")
    require(set(manifest["packages"]) == set(PACKAGES.values()), "invalid-release-package-set")
    for service in SERVICES:
        root_dir(path / service)
        actual = tree_hashes(path / service)
        declared = {name.split("/", 1)[1]: sha for name, sha in manifest["files"].items()
                    if name.startswith(service + "/")}
        require(actual == declared, "release-file-drift")
    root_dir(path / "bin")
    require({item.name for item in (path / "bin").iterdir()} == set(manifest["packages"]), "unexpected-release-bin-path")
    for name, entry in manifest["packages"].items():
        package = verify_package(name, entry)
        link = path / "bin" / name
        require(link.is_symlink() and link.readlink() == package, "release-package-pointer-drift")
    return manifest


def unit_state(service):
    fields = ("FragmentPath", "DropInPaths", "ActiveState", "MainPID", "UnitFileState", "NeedDaemonReload", "InvocationID")
    flags = [argument for field in fields for argument in ("-p", field)]
    output = command(["systemctl", "show", *flags, unit_name(service)], "unit-inspection-failed")
    state = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    require(set(fields).issubset(state), "incomplete-unit-state")
    return state


def listeners():
    output = command(["ss", "-H", "-lntup"], "listener-inspection-failed")
    result = {port: [] for port in (*SERVICES.values(), 9094)}
    for line in output.splitlines():
        fields = line.split(maxsplit=6)
        if len(fields) >= 6:
            address, _, port = fields[4].rpartition(":")
            if port.isdecimal() and int(port) in result:
                result[int(port)].append([fields[0], address, sorted(set(re.findall(r"pid=(\d+)", line)))])
    return result


def listener_gate(ports, states, expected_services):
    require(not ports[9094], "unexpected-alertmanager-cluster-listener")
    for service, port in SERVICES.items():
        expected = []
        if service in expected_services:
            state = states[service]
            require(state["ActiveState"] == "active" and int(state["MainPID"]) > 0, "managed-service-inactive")
            expected = [["tcp", "127.0.0.1", [state["MainPID"]]]]
        require(ports[port] == expected, "foreign-or-incorrect-listener")


def verify_process_paths(states, services):
    for service in services:
        pid = int(states[service]["MainPID"])
        package = PACKAGES[service]
        executable = ROOT / "current" / "bin" / package / EXECUTABLES[service]
        # A previous package is permitted during compensation only via the journal-specific unit check.
        require((Path("/proc") / str(pid) / "exe").readlink() == executable.resolve(strict=True),
                "process-executable-drift")


def resource_gate(memory_mib, disk_gib, reserve=0, enforce=True):
    memory = Path("/proc/meminfo").read_text()
    available = int(re.search(r"^MemAvailable:\s+(\d+)", memory, re.M)[1]) // 1024
    require(not enforce or available >= max(1024, memory_mib), "memory-admission-failed")
    volumes = [ROOT.parent, DATA.parent, KEYS.parent, CACHE.parent]
    volumes += [path for path in (ROOT, DATA, KEYS, CACHE) if path.is_dir()]
    free = min(shutil.disk_usage(path).free for path in volumes)
    require(not enforce or free >= max(5, disk_gib) * GIB + reserve, "disk-admission-failed")
    return {"available_mib": available, "minimum_free_mib": free // MIB}


def deployed_state():
    root_dir(SYSTEMD)
    for path in (ROOT, DATA, KEYS):
        root_dir(path.parent)
        if path.exists() or path.is_symlink():
            root_dir(path)
    if ROOT.exists():
        marker = ROOT / "owner"
        require(root_file(marker) and marker.read_text() == "monitoring-ansible-v1\n", "foreign-installation-root")
        for subdir in ("releases", "packages"):
            root_dir(ROOT / subdir)
    else:
        require(not DATA.exists() and not KEYS.exists(), "foreign-state-or-credential-root")
    state = read_json(ROOT / "state.json", {"current": None, "previous": None, "running": False})
    journal = read_json(ROOT / "journal.json")
    return state, journal


def inspect_units(current, journal):
    states = {service: unit_state(service) for service in SERVICES}
    allowed_releases = [item for item in (current, journal and journal["new"], journal and journal["old"]) if item]
    for service, state in states.items():
        path = unit_file(service)
        allowed_hashes = {file_hash(release_path(release) / unit_source(service)) for release in allowed_releases}
        if path.exists() or path.is_symlink():
            require(root_file(path) and file_hash(path) in allowed_hashes, "foreign-or-modified-unit")
        else:
            require(not current or journal, "missing-managed-unit")
        require(state["FragmentPath"] in {"", str(path)} and not state["DropInPaths"]
                and state["UnitFileState"] in {"", "disabled"} and (
                    state["NeedDaemonReload"] == "no" or journal
                ), "foreign-unit-state")
    return states


def foreign_packages():
    names = ("prometheus", "prometheus-alertmanager", "alertmanager", "grafana", "grafana-enterprise")
    for name in names:
        result = subprocess.run(
            ["dpkg-query", "-W", "-f=${db:Status-Status}", name], check=False, capture_output=True, text=True,
        )
        require(result.returncode in (0, 1) and result.stdout not in {"installed", "unpacked", "half-configured"},
                "foreign-distribution-package")
    for directory in (Path("/usr/local/bin"), Path("/usr/bin")):
        for name in ("prometheus", "alertmanager", "grafana", "grafana-server"):
            path = directory / name
            require(not path.exists() and not path.is_symlink(), "foreign-monitoring-binary")
    for config in (Path("/etc/prometheus"), Path("/etc/alertmanager"), Path("/etc/grafana")):
        require(not config.exists() and not config.is_symlink(), "foreign-configuration-root")


def require_platform():
    release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    require(os.uname().machine == "x86_64" and release.get("ID") == "ubuntu"
            and release.get("VERSION_ID", "").strip('"') == "24.04"
            and Path("/proc/1/comm").read_text().strip() == "systemd", "unsupported-platform")


def make_plan(params):
    artifacts, blockers = locked_artifacts(params["lock"])
    state, journal = deployed_state()
    current = state["current"]
    running = state.get("running", bool(current))
    change = params["change"]
    if journal:
        require(params["change"] == "recover", "unfinished-activation")
        for pointer in {journal["old"], journal["new"]} - {None}:
            verify_release(pointer)
    else:
        require(params["change"] != "recover", "no-interrupted-activation")
    before = verify_release(current) if current else None
    link = ROOT / "current"
    if not journal:
        exists = link.exists() or link.is_symlink()
        require((not exists and not current) or (current and link.is_symlink()
                and link.readlink() == release_path(current)), "active-release-pointer-drift")
    else:
        require(not (link.exists() or link.is_symlink()) or (link.is_symlink() and link.readlink() in
                {release_path(value) for value in (journal["old"], journal["new"]) if value}), "recovery-pointer-drift")
    foreign_packages()
    states = inspect_units(current, journal)
    ports = listeners()
    if journal or (change == "stop" and running):
        active = {service for service, value in states.items() if value["ActiveState"] == "active"}
        # A failed service may own no socket. Any extant socket must be its exact managed listener.
        present = {service for service in active if ports[SERVICES[service]]}
        listener_gate(ports, states, present)
        if not journal:
            verify_process_paths(states, present)
    else:
        listener_gate(ports, states, SERVICES if running else ())
        if running:
            verify_process_paths(states, SERVICES)
        else:
            require(all(value["ActiveState"] == "inactive" and (current or not value["FragmentPath"])
                        for value in states.values()),
                    "foreign-service-activity")
    if change == "deploy":
        after_id, after = candidate(params["files"], params["units"], artifacts)
        actions = service_actions(before if running else None, after)
        if before and before["packages"] != after["packages"]:
            blockers.append("package-change-requires-separate-migration")
        if not params["controller_ready"]:
            blockers.append("controller-lock-unresolved")
        if actions and not blockers:
            for name, item in artifacts.items():
                if not package_dir(name, item).exists() and not root_file(CACHE / item["filename"]):
                    blockers.append("missing-cache-" + name)
    elif change == "rollback":
        require(running, "rollback-requires-active-release")
        after_id = state["previous"]
        require(after_id and current and after_id != current, "no-previous-release")
        after = verify_release(after_id)
        require(after["packages"] == before["packages"], "rollback-package-incompatible")
        actions = service_actions(before, after)
        blockers = []
    elif change == "stop":
        require(current, "no-release-to-stop")
        after_id, after = current, before
        actions = {service: "stop" for service in recovery_order(SERVICES)} if running else {}
        blockers = []
    else:
        after_id = journal["old"]
        after = verify_release(after_id) if after_id else None
        actions = {service: "recover" for service in journal["actions"]}
        blockers = []
    missing_packages = [
        item["bytes"] for name, item in artifacts.items()
        if item["status"] == "resolved" and item["bytes"] and not package_dir(name, item).exists()
    ] if actions and change == "deploy" and not blockers else []
    reserve = 2 * GIB + max(missing_packages) if missing_packages else 0
    resources = resource_gate(params["memory_mib"], params["disk_gib"], reserve, enforce=change != "stop")
    approval_input = {
        "target": params["target"], "host": params["host"], "change": change,
        "machine": digest(Path("/etc/machine-id").read_bytes()),
        "boot": digest(Path("/proc/sys/kernel/random/boot_id").read_bytes()),
        "state": state, "journal": journal, "new": after_id, "actions": actions,
        "units": states, "ports": ports, "artifact_lock": digest(encoded(params["lock"])),
        "admission": [params["memory_mib"], params["disk_gib"]],
    }
    summary = {"status": "planned", "plan_id": digest(encoded(approval_input)), "actions": actions,
               "blockers": sorted(blockers), "current": current, "candidate": after_id, "resources": resources,
               "target": params["target"], "change": change}
    old_files = before["files"] if before else {}
    new_files = after["files"] if after else {}
    summary["changed_files"] = sorted(
        name for name in set(old_files) | set(new_files) if old_files.get(name) != new_files.get(name)
    )
    return summary, state, journal


def credentials_payload(values):
    require(len(values) == 7, "missing-vault-input")
    for key in ("prometheus", "observer", "grafana_admin", "grafana_key"):
        require(re.fullmatch(r"[!-~]{20,128}", values.get(key) or ""), "invalid-vault-input")
    require(not any(":" in values[key] for key in ("prometheus", "observer")), "invalid-basic-auth-input")
    require(len(values["grafana_key"]) >= 32 and
            re.fullmatch(r"[A-Za-z0-9_-]{32,128}", values.get("webhook") or ""), "invalid-vault-input")
    require(len({values[key] for key in ("prometheus", "observer", "grafana_admin", "grafana_key", "webhook")}) == 5,
            "credential-reuse")
    for key in ("prometheus_bcrypt", "observer_bcrypt"):
        require(re.fullmatch(r"\$2[aby]\$(?:12|13|14)\$[./A-Za-z0-9]{53}", values.get(key) or ""),
                "invalid-bcrypt-input")
    payload = {path: (values[key].encode(), service) for path, (key, service) in SECRET_ITEMS.items()}
    # JSON is a safe YAML subset. Never interpolate passwords or hashes through a shell.
    web_config = {"basic_auth_users": {"prometheus": values["prometheus_bcrypt"],
                                       "observer": values["observer_bcrypt"]}}
    payload["alertmanager/web.yml"] = (encoded(web_config), "alertmanager")
    return payload


def account_exists(command_name, name):
    result = subprocess.run(["getent", command_name, name], capture_output=True, check=False, text=True)
    require(result.returncode in (0, 2), "account-inspection-failed")
    return result.returncode == 0


def private_directory(path, mode, owner=0, group=0):
    if not path.exists() and not path.is_symlink():
        path.mkdir(mode=mode)
        os.chown(path, owner, group)
        path.chmod(mode)
    details = path.lstat()
    require(stat.S_ISDIR(details.st_mode) and details.st_uid == owner and details.st_gid == group
            and stat.S_IMODE(details.st_mode) == mode, "invalid-managed-directory-access")


def assert_credential(path, gid):
    require(root_file(path) and path.stat().st_gid == gid and stat.S_IMODE(path.stat().st_mode) == 0o640,
            "unsafe-credential-file")


def verify_vault_bundle(payload):
    import grp

    for relative, (value, service) in payload.items():
        path = KEYS / relative
        assert_credential(path, grp.getgrnam("mon-" + service).gr_gid)
        require(path.read_bytes() == value, "credential-change-requires-separate-rotation")


def prepare_identity_and_state(payload):
    import grp
    import pwd

    if not ROOT.exists():
        for service in SERVICES:
            name = "mon-" + service
            require(not account_exists("passwd", name) and not account_exists("group", name), "foreign-service-account")
        ROOT.mkdir(mode=0o755)
        ROOT.chmod(0o755)
        for child in ("releases", "packages"):
            (ROOT / child).mkdir(mode=0o755)
            (ROOT / child).chmod(0o755)
        atomic_file(ROOT / "owner", b"monitoring-ansible-v1\n")
    private_directory(DATA, 0o751)
    private_directory(KEYS, 0o751)
    for service in SERVICES:
        name = "mon-" + service
        home = DATA / service
        if not account_exists("group", name):
            command(["groupadd", "--system", name], "group-creation-failed")
        group = grp.getgrnam(name)
        if not account_exists("passwd", name):
            command(["useradd", "--system", "--gid", name, "--home-dir", str(home),
                     "--shell", "/usr/sbin/nologin", "--no-create-home", name], "user-creation-failed")
        user = pwd.getpwnam(name)
        require(user.pw_gid == group.gr_gid and user.pw_shell == "/usr/sbin/nologin"
                and user.pw_dir == str(home) and user.pw_uid != 0 and group.gr_gid != 0, "foreign-service-account")
        private_directory(home, 0o750, user.pw_uid, group.gr_gid)
        private_directory(KEYS / service, 0o750, 0, group.gr_gid)
    for name, (value, service) in payload.items():
        path = KEYS / name
        gid = grp.getgrnam("mon-" + service).gr_gid
        if path.exists() or path.is_symlink():
            assert_credential(path, gid)
            require(path.read_bytes() == value, "credential-change-requires-separate-rotation")
        else:
            atomic_file(path, value, 0o640, gid)


def validate_identity_and_credentials():
    import grp
    import pwd

    for service in SERVICES:
        name = "mon-" + service
        group = grp.getgrnam(name)
        user = pwd.getpwnam(name)
        home = DATA / service
        details = home.lstat()
        require(user.pw_gid == group.gr_gid and user.pw_uid != 0 and group.gr_gid != 0
                and user.pw_shell == "/usr/sbin/nologin" and user.pw_dir == str(home)
                and stat.S_ISDIR(details.st_mode) and details.st_uid == user.pw_uid
                and details.st_gid == group.gr_gid and stat.S_IMODE(details.st_mode) == 0o750,
                "service-identity-drift")
        config = KEYS / service
        root_dir(config)
        require(config.stat().st_gid == group.gr_gid and stat.S_IMODE(config.stat().st_mode) == 0o750,
                "credential-directory-drift")
    for relative, service in [(key, spec[1]) for key, spec in SECRET_ITEMS.items()] + [
        ("alertmanager/web.yml", "alertmanager")
    ]:
        assert_credential(KEYS / relative, grp.getgrnam("mon-" + service).gr_gid)


def stage_release(release_id, manifest, files, artifacts, params):
    release = release_path(release_id)
    if release.exists():
        verify_release(release_id)
        return release
    with tempfile.TemporaryDirectory(prefix=".release-", dir=release.parent) as temp:
        stage = Path(temp)
        (stage / "bin").mkdir()
        for name, artifact in artifacts.items():
            if not package_dir(name, artifact).exists():
                resource_gate(params["memory_mib"], params["disk_gib"], 2 * GIB + artifact["bytes"])
            package = install_package(name, artifact)
            (stage / "bin" / name).symlink_to(package)
        for filename, content in files.items():
            path = stage / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_file(path, content.encode(), 0o644)
        atomic_file(stage / "manifest.json", encoded(manifest))
        for directory in (child for child in stage.rglob("*") if child.is_dir() and not child.is_symlink()):
            directory.chmod(0o755)
            sync_directory(directory)
        stage.chmod(0o755)
        sync_directory(stage)
        os.rename(stage, release)
        sync_directory(release.parent)
    return release


def check_candidate(release):
    binary = release / "bin"
    promtool = str(binary / "prometheus/promtool")
    amtool = str(binary / "alertmanager/amtool")
    command([promtool, "check", "config", str(release / "prometheus/prometheus.yml")], "prometheus-config-invalid")
    command([promtool, "check", "rules", str(release / "prometheus/rules/prometheus-self.yml")], "prometheus-rules-invalid")
    command([promtool, "check", "web-config", str(KEYS / "alertmanager/web.yml")], "alertmanager-auth-config-invalid")
    command([amtool, "check-config", str(release / "alertmanager/alertmanager.yml")], "alertmanager-config-invalid")
    command([str(binary / "node/bin/node"), "--check", str(release / "webhook/alert-webhook.mjs")], "receiver-source-invalid")
    manifest = verify_release(release.name)
    for service, flags in (("prometheus", ["--version"]), ("alertmanager", ["--version"]),
                           ("grafana", ["--version"]), ("webhook", ["--version"])):
        package = PACKAGES[service]
        version = manifest["packages"][package]["version"]
        output = command([str(binary / package / EXECUTABLES[service]), *flags], "binary-version-failed")
        require(re.search(rf"(?<![\d.]){re.escape(version)}(?![\d.])", output), "unexpected-binary-version")
    import configparser

    grafana = configparser.ConfigParser(interpolation=None)
    grafana.read_string((release / "grafana/grafana.ini").read_text())
    require(grafana["server"]["http_addr"] == "127.0.0.1" and grafana["server"].getint("http_port") == 3000
            and not grafana["auth.anonymous"].getboolean("enabled"), "grafana-config-invalid")
    dashboard = json.loads((release / "grafana/dashboards/prometheus-self-monitoring.json").read_bytes())
    require(len(dashboard["panels"]) == 7 and all(panel["targets"][0]["expr"] for panel in dashboard["panels"]),
            "grafana-dashboard-invalid")
    with tempfile.TemporaryDirectory(prefix=".unit-verify-", dir=ROOT) as temp:
        units = []
        for service in SERVICES:
            unit = Path(temp) / unit_name(service)
            proposed = (release / unit_source(service)).read_text().replace(str(ROOT / "current"), str(release))
            unit.write_text(proposed)
            units.append(str(unit))
        command(["systemd-analyze", "verify", *units], "systemd-unit-invalid")


def http(path, service, headers=None, data=None, opener=None):
    url = f"http://127.0.0.1:{SERVICES[service]}{path}"
    request = urllib.request.Request(url, data=data, headers=headers or {})
    if opener is None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=5) as response:
        body = response.read(2 * MIB + 1)
        require(len(body) <= 2 * MIB, "health-response-too-large")
        return body


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def basic_auth(user, path):
    return "Basic " + base64.b64encode(user.encode() + b":" + path.read_bytes()).decode()


def prometheus_query(expression, service="prometheus", opener=None, timestamp=None):
    route = "/api/v1/query"
    if service == "grafana":
        route = "/api/datasources/proxy/uid/prometheus-self" + route
    query = {"query": expression}
    if timestamp is not None:
        query["time"] = timestamp
    result = json.loads(http(route + "?" + urllib.parse.urlencode(query), service, opener=opener))
    require(result["status"] == "success", "prometheus-query-failed")
    return result["data"]["result"]


def prometheus_health(startup=False, deadline=None, after=None, poll_gate=None):
    discovered = False
    first_scrape = None
    deadline = deadline if deadline is not None else time.monotonic() + 240
    while True:
        require(not startup or time.monotonic() < deadline, "prometheus-startup-deadline")
        if poll_gate:
            poll_gate()
        try:
            http("/-/ready", "prometheus")
            body = json.loads(http("/api/v1/targets?state=any", "prometheus"))["data"]
        except (OSError, urllib.error.URLError):
            require(startup and not discovered and time.monotonic() < deadline, "prometheus-readiness-failed")
            time.sleep(2)
            continue
        active = body["activeTargets"]
        require(not body["droppedTargets"] and len(active) <= 1, "unexpected-prometheus-inventory")
        if active:
            target = active[0]
            require(target["labels"] == {"job": "prometheus", "instance": "127.0.0.1:9090"}
                    and target["scrapePool"] == "prometheus"
                    and target["discoveredLabels"]["__address__"] == "127.0.0.1:9090"
                    and target["scrapeUrl"] == "http://127.0.0.1:9090/metrics", "unexpected-prometheus-target")
            discovered = True
            require(not target["lastError"] and target["health"] in {"up", "unknown"}, "prometheus-scrape-failed")
            if target["health"] == "up":
                result = prometheus_query('increase(prometheus_tsdb_head_samples_appended_total{job="prometheus"}[5m])')
                last_scrape = datetime.fromisoformat(target["lastScrape"].replace("Z", "+00:00")).timestamp()
                fresh = -5 <= time.time() - last_scrape <= 120
                if after is not None:
                    fresh = fresh and last_scrape >= after
                    if fresh and first_scrape is None:
                        first_scrape = last_scrape
                    fresh = fresh and last_scrape > first_scrape
                if fresh and any(float(series["value"][1]) > 0 for series in result):
                    require(not startup or time.monotonic() < deadline, "prometheus-startup-deadline")
                    return
        else:
            require(not discovered, "prometheus-target-disappeared")
        require(startup and time.monotonic() < deadline, "prometheus-startup-deadline")
        time.sleep(2)


def grafana_session():
    session = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )
    login = encoded({"user": "admin", "password": (KEYS / "grafana/admin-password").read_text()})
    http("/login", "grafana", {"Content-Type": "application/json"}, data=login, opener=session)
    return session


def grafana_health(session=None, panels=False):
    health = json.loads(http("/api/health", "grafana"))
    require(health.get("database") == "ok", "grafana-database-unhealthy")
    session = session or grafana_session()
    user = json.loads(http("/api/user", "grafana", opener=session))
    require(user.get("login") == "admin", "grafana-auth-failed")
    if panels:
        source = json.loads(http("/api/datasources/uid/prometheus-self", "grafana", opener=session))
        require(source["url"] == "http://127.0.0.1:9090", "grafana-datasource-drift")
        dashboard = json.loads((ROOT / "current/grafana/dashboards/prometheus-self-monitoring.json").read_bytes())
        provisioned = json.loads(http("/api/dashboards/uid/" + dashboard["uid"], "grafana", opener=session))
        expected = [panel["targets"][0]["expr"] for panel in dashboard["panels"]]
        require(expected == [panel["targets"][0]["expr"] for panel in provisioned["dashboard"]["panels"]],
                "grafana-dashboard-drift")
        timestamp = str(time.time())
        for expression in expected:
            direct = prometheus_query(expression, timestamp=timestamp)
            proxy = prometheus_query(expression, "grafana", opener=session, timestamp=timestamp)
            require(direct and direct == proxy, "grafana-panel-mismatch")
    return session


def current_health(service, startup=False, deadline=None, after=None, poll_gate=None):
    if service == "webhook":
        token = (KEYS / "webhook/token").read_text()
        health = json.loads(http("/healthz", service, {"Authorization": "Bearer " + token}))
        require(health.get("status") == "ok" and 0 <= health.get("retained", -1) <= 256, "receiver-health-invalid")
    elif service == "alertmanager":
        http("/-/ready", service, {"Authorization": basic_auth("observer", KEYS / "alertmanager/observer-password")})
        http("/api/v2/status", service, {"Authorization": basic_auth("prometheus", KEYS / "prometheus/alertmanager-password")})
    elif service == "prometheus":
        prometheus_health(startup, deadline, after, poll_gate)
    else:
        grafana_health()


def await_service(service, params, deadline=None, after=None):
    deadline = deadline or time.monotonic() + 45

    def inspect():
        resource_gate(params["memory_mib"], params["disk_gib"])
        states = {name: unit_state(name) for name in SERVICES}
        ports = listeners()
        active = {name for name, value in states.items() if value["ActiveState"] == "active" and ports[SERVICES[name]]}
        listener_gate(ports, states, active)
        require(states[service]["ActiveState"] not in {"failed", "inactive"}, "service-start-failed")
        if service in active:
            verify_process_paths(states, [service])
        return active

    def poll_gate():
        require(service in inspect(), "service-listener-disappeared")

    while True:
        active = inspect()
        if service in active:
            try:
                current_health(service, startup=after is not None, deadline=deadline, after=after, poll_gate=poll_gate)
                return
            except (OSError, urllib.error.URLError):
                require(time.monotonic() < deadline, "service-readiness-failed")
        require(time.monotonic() < deadline, "service-readiness-failed")
        time.sleep(2)


def switch_pointer(release_id):
    current = ROOT / "current"
    if release_id is None:
        current.unlink(missing_ok=True)
    else:
        with tempfile.TemporaryDirectory(prefix=".pointer-", dir=ROOT) as temp:
            link = Path(temp) / "current"
            link.symlink_to(release_path(release_id))
            os.replace(link, current)
    sync_directory(ROOT)


def sync_units(old, new):
    old_manifest = verify_release(old) if old else None
    new_manifest = verify_release(new) if new else None
    changed = False
    for service in SERVICES:
        path = unit_file(service)
        name = unit_source(service)
        if new and root_file(path) and file_hash(path) == new_manifest["files"][name]:
            continue
        if path.exists() or path.is_symlink():
            known_hashes = {manifest["files"][name] for manifest in (old_manifest, new_manifest) if manifest}
            require(root_file(path) and file_hash(path) in known_hashes, "unit-drift-during-activation")
        if new:
            atomic_file(path, (release_path(new) / name).read_bytes(), 0o644)
        else:
            path.unlink(missing_ok=True)
            sync_directory(path.parent)
        changed = True
    return changed


def apply_service_actions(actions, params):
    for service in SERVICES:
        action = actions.get(service)
        if action is None:
            continue
        resource_gate(params["memory_mib"], params["disk_gib"])
        started = time.monotonic()
        wall_started = time.time()
        baseline = None
        if action == "reload":
            baseline = reload_timestamp(service)
        command(["systemctl", action, unit_name(service)], "service-action-failed", timeout=60)
        if action == "reload":
            await_reload(service, baseline)
        deadline = started + (240 if service == "prometheus" else 60)
        await_service(service, params, deadline, None if action == "reload" else wall_started)


def reload_timestamp(service):
    prefix = "prometheus" if service == "prometheus" else "alertmanager"
    headers = {}
    if service == "alertmanager":
        headers = {"Authorization": basic_auth("observer", KEYS / "alertmanager/observer-password")}
    metrics = http("/metrics", service, headers).decode()
    stamp = re.search(rf"^{prefix}_config_last_reload_success_timestamp_seconds ([^\r\n]+)$", metrics, re.M)
    success = re.search(rf"^{prefix}_config_last_reload_successful ([^\r\n]+)$", metrics, re.M)
    require(stamp and success, "reload-metric-unavailable")
    return float(stamp[1]), float(success[1])


def await_reload(service, baseline):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        stamp, success = reload_timestamp(service)
        if stamp > baseline[0] and success == 1:
            return
        time.sleep(2)
    raise GateError("config-reload-failed")


def verify_stack(params, full=False, session=None):
    validate_identity_and_credentials()
    states = {service: unit_state(service) for service in SERVICES}
    listener_gate(listeners(), states, SERVICES)
    verify_process_paths(states, SERVICES)
    require(all(re.fullmatch(r"[a-f0-9]{32}", value["InvocationID"]) for value in states.values()),
            "service-invocation-id-unavailable")
    require(not any(value["NeedDaemonReload"] != "no" for value in states.values()), "stale-systemd-unit")
    for service in ("webhook", "alertmanager", "prometheus"):
        current_health(service)
    session = grafana_health(session, panels=full)
    if full:
        for endpoint, service in (("/api/v2/status", "alertmanager"), ("/healthz", "webhook")):
            try:
                http(endpoint, service)
            except urllib.error.HTTPError as error:
                require(error.code == 401, "unexpected-unauthenticated-response")
            else:
                raise GateError("anonymous-monitoring-access")
        rules = json.loads(http("/api/v1/rules", "prometheus"))["data"]["groups"]
        require(len(rules) == 1 and rules[0]["name"] == "prometheus-self" and len(rules[0]["rules"]) == 6
                and all(rule["health"] == "ok" for rule in rules[0]["rules"]), "unexpected-active-rule-inventory")
        auth = {"Authorization": basic_auth("observer", KEYS / "alertmanager/observer-password")}
        alerts = json.loads(http("/api/v2/alerts", "alertmanager", auth))
        require(not any("synthetic" in alert["labels"] for alert in alerts), "synthetic-alert-active")
    resources = resource_gate(params["memory_mib"], params["disk_gib"])
    resources["service_rss_mib"] = round(sum(
        int(re.search(r"^VmRSS:\s+(\d+)", (Path("/proc") / value["MainPID"] / "status").read_text(), re.M)[1])
        for value in states.values()
    ) / 1024, 2)
    resources["tsdb_bytes"] = sum(
        path.stat().st_size for path in (DATA / "prometheus").rglob("*") if path.is_file() and not path.is_symlink()
    )
    require(resources["tsdb_bytes"] <= 512 * MIB, "tsdb-pilot-growth-limit")
    return session, resources, [value["InvocationID"] for value in states.values()]


def validate(params):
    state, journal = deployed_state()
    require(state["current"] and state.get("running", True) and not journal, "no-stable-deployment")
    manifest = verify_release(state["current"])
    require((ROOT / "current").is_symlink() and (ROOT / "current").readlink() == release_path(state["current"])
            and manifest, "active-release-pointer-drift")
    inspect_units(state["current"], None)
    start = previous = time.monotonic()
    wall_start = wall_previous = time.time()
    observations = renewals = 0
    session = None
    observed_state = None
    initial_failures = None
    statistics = {}
    seconds = params["observation_seconds"]
    while True:
        now = time.monotonic()
        wall_now = time.time()
        require(now - previous <= 60 and 0 <= wall_now - wall_previous <= 60
                and abs((wall_now - wall_start) - (now - start)) <= 5, "continuous-window-interrupted")
        if seconds and renewals < 3 and now - start >= (renewals + 1) * 480:
            session = grafana_session()
            renewals += 1
        session, resources, unit_identity = verify_stack(params, full=True, session=session)
        counters = notification_failures()
        if initial_failures is None:
            initial_failures = counters
            statistics = {"min_available_mib": resources["available_mib"],
                          "min_free_mib": resources["minimum_free_mib"],
                          "peak_service_rss_mib": resources["service_rss_mib"],
                          "peak_tsdb_bytes": resources["tsdb_bytes"]}
        require(counters == initial_failures, "notification-failures-or-counter-reset")
        statistics["min_available_mib"] = min(statistics["min_available_mib"], resources["available_mib"])
        statistics["min_free_mib"] = min(statistics["min_free_mib"], resources["minimum_free_mib"])
        statistics["peak_service_rss_mib"] = max(statistics["peak_service_rss_mib"], resources["service_rss_mib"])
        statistics["peak_tsdb_bytes"] = max(statistics["peak_tsdb_bytes"], resources["tsdb_bytes"])
        if observed_state is None:
            observed_state = unit_identity
        require(unit_identity == observed_state, "continuous-service-identity-changed")
        elapsed = now - start
        observations += 1
        if not seconds or (elapsed >= seconds and observations >= 61 and renewals == 3):
            return {"status": "validated", "resources": statistics, "observations": observations,
                    "panel_comparisons": observations * 7, "session_renewals": renewals, "elapsed_seconds": int(elapsed)}
        previous, wall_previous = now, wall_now
        time.sleep(max(0, start + observations * 30 - time.monotonic()))


def metric_total(metrics, name, required=True):
    rows = re.findall(rf"^{re.escape(name)}(?:\{{[^\r\n]*\}})?[ \t]+([^\s]+)", metrics, re.M)
    require(rows or not required, "required-metric-unavailable")
    return sum(float(row) for row in rows)


def notification_failures():
    prometheus = http("/metrics", "prometheus").decode()
    auth = {"Authorization": basic_auth("observer", KEYS / "alertmanager/observer-password")}
    alertmanager = http("/metrics", "alertmanager", auth).decode()
    return (metric_total(prometheus, "prometheus_notifications_errors_total"),
            metric_total(alertmanager, "alertmanager_notifications_failed_total", required=False))


@contextlib.contextmanager
def host_lock():
    with os.fdopen(os.open("/run/lock/monitoring-ansible.lock", os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR, 0o600), "rb+") as lock:
        info = os.fstat(lock.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_nlink == 1, "unsafe-host-lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise GateError("monitoring-transaction-busy") from error
        yield


def compensate(journal, params):
    old, new = journal["old"], journal["new"]
    if old:
        verify_release(old)
    inspect_units(old, journal)
    command_states = {service: unit_state(service) for service in SERVICES}
    ports = listeners()
    present = {service for service, value in command_states.items() if value["ActiveState"] == "active"
               and ports[SERVICES[service]]}
    listener_gate(ports, command_states, present)
    for service in recovery_order(journal["actions"]):
        if command_states[service]["ActiveState"] not in {"inactive", "failed"}:
            command(["systemctl", "stop", unit_name(service)], "rollback-stop-failed", timeout=45)
    switch_pointer(old)
    changed_units = sync_units(new, old)
    if changed_units or any(value["NeedDaemonReload"] == "yes" for value in command_states.values()):
        command(["systemctl", "daemon-reload"], "rollback-daemon-reload-failed")
    if journal["previous_state"].get("running", bool(old)):
        apply_service_actions({service: "start" for service in journal["actions"]}, params)
        verify_stack(params, full=True)
    else:
        listener_gate(listeners(), {}, ())
    atomic_file(ROOT / "state.json", encoded(journal["previous_state"]))
    (ROOT / "journal.json").unlink()
    sync_directory(ROOT)


def apply(params):
    with host_lock():
        plan, state, previous_journal = make_plan(params)
        if not plan["actions"]:
            require(not plan["blockers"], "deployment-prerequisites-unresolved")
            if params["change"] == "deploy" and state["current"]:
                verify_vault_bundle(credentials_payload(params["credentials"]))
                verify_stack(params, full=True)
            return False, {"status": "applied"}
        approve(plan, params["approval"])
        if params["change"] == "recover":
            compensate(previous_journal, params)
            return True, {"status": "applied"}
        before, after = plan["current"], plan["candidate"]
        if params["change"] == "deploy":
            artifacts, _ = locked_artifacts(params["lock"])
            _, manifest = candidate(params["files"], params["units"], artifacts)
            prepare_identity_and_state(credentials_payload(params["credentials"]))
            release = stage_release(after, manifest, params["files"], artifacts, params)
        elif params["change"] == "rollback":
            release = release_path(after)
        if params["change"] != "stop":
            check_candidate(release)
        fresh_plan, _, _ = make_plan(params)
        approve(fresh_plan, params["approval"])
        if params["change"] != "stop" and state.get("running", bool(before)):
            verify_stack(params)
        actions = plan["actions"]
        journal = {"old": before, "new": after, "actions": actions, "previous_state": state}
        atomic_file(ROOT / "journal.json", encoded(journal))
        try:
            if params["change"] == "stop":
                for service in recovery_order(actions):
                    command(["systemctl", "stop", unit_name(service)], "ordered-stop-failed", timeout=45)
                listener_gate(listeners(), {}, ())
                next_state = {**state, "running": False}
            else:
                changed_units = sync_units(before, after)
                switch_pointer(after)
                if changed_units:
                    command(["systemctl", "daemon-reload"], "daemon-reload-failed")
                apply_service_actions(actions, params)
                verify_stack(params, full=True)
                previous = before if before != after else state["previous"]
                next_state = {"current": after, "previous": previous, "running": True}
            atomic_file(ROOT / "state.json", encoded(next_state))
            (ROOT / "journal.json").unlink()
            sync_directory(ROOT)
        except Exception as error:
            try:
                compensate(journal, params)
            except Exception:
                raise GateError("activation-failed-recovery-required") from error
            raise GateError("activation-failed-previous-state-restored") from error
        return True, {"status": "applied"}
