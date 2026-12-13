#!/usr/bin/env python3
"""Use the locked controller and exactly one private inventory target."""

import argparse
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "inventories/operator/hosts.yml"


def target_settings(inventory, target):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", target):
        raise ValueError("Provide one literal monitoring target alias.")
    try:
        group = inventory["all"]["children"]["monitoring_linux"]
        host = group["hosts"][target]
        address = host["ansible_host"]
        if not (host["monitoring_target_enabled"] is True and host.get("ansible_connection", "ssh") == "ssh"
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", address)
                and address not in {"localhost", "0.0.0.0"} and not address.startswith("127.")):
            raise ValueError()
        return host
    except (KeyError, TypeError, ValueError):
        raise ValueError("The private inventory does not enable that exact SSH target.") from None


def check_controller():
    lock = json.loads((ROOT / "requirements-controller.lock").read_text())
    actual = ".".join(str(part) for part in sys.version_info[:3])
    if lock["status"] != "resolved" or actual != lock["python"]["version"]:
        raise ValueError("Use the locked controller Python version and dependencies.")
    for package in lock["wheels"]:
        if version(package["name"]) != package["version"]:
            raise ValueError("A controller dependency differs from the lock.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("play", choices=("preflight", "deploy", "validate", "rollback"))
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--limit", required=True)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--diff", action="store_true")
    parser.add_argument("--approval")
    parser.add_argument("--change", choices=("deploy", "rollback", "recover", "stop"))
    parser.add_argument("--vault-id")
    parser.add_argument("--become-prompt", action="store_true")
    parser.add_argument("--soak", action="store_true")
    args = parser.parse_args()
    try:
        check_controller()
        import yaml

        if (args.inventory.resolve() != INVENTORY or INVENTORY.is_symlink() or INVENTORY.parent.is_symlink()
            or stat.S_IMODE(INVENTORY.stat().st_mode) != 0o600):
            raise ValueError("Use the protected project-private operator inventory.")
        target_settings(yaml.safe_load(INVENTORY.read_text()), args.limit)
        if args.approval and (args.play not in {"deploy", "rollback"} or args.check
                              or not re.fullmatch(r"[a-f0-9]{64}", args.approval)):
            raise ValueError("Approval belongs to one exact apply plan.")
        if args.change and (args.play not in {"preflight", "rollback"}
                            or args.play == "rollback" and args.change == "deploy"):
            raise ValueError("The requested change is unavailable in this playbook.")
        if args.soak and (args.play != "validate" or args.check):
            raise ValueError("The stability window requires a live validate operation.")
        if args.vault_id and not re.fullmatch(r"[A-Za-z0-9_-]+@prompt", args.vault_id):
            raise ValueError("Use an environment-scoped Vault ID with @prompt.")
        if args.play == "deploy" and not args.check:
            vault_file = INVENTORY.parent / "vault.yml"
            if (not args.vault_id or vault_file.is_symlink() or stat.S_IMODE(vault_file.stat().st_mode) != 0o600):
                raise ValueError("Live deploy requires the operator Vault and unlock prompt.")
            with vault_file.open("rb") as stream:
                if stream.read(15) != b"$ANSIBLE_VAULT;":
                    raise ValueError("The Vault must be file-level encrypted.")
        command = [str(Path(sys.executable).with_name("ansible-playbook")), "-i", str(INVENTORY),
                   "--limit", args.limit, str(ROOT / "playbooks" / (args.play + ".yml"))]
        for enabled, flag in ((args.check, "--check"), (args.diff, "--diff"),
                              (args.become_prompt, "--ask-become-pass")):
            if enabled:
                command.append(flag)
        if args.play == "deploy" and not args.check:
            command.extend(["--vault-id", args.vault_id, "--extra-vars", "@" + str(vault_file)])
        values = {}
        if args.approval:
            values["monitoring_approval"] = args.approval
        if args.change:
            values["monitoring_requested_change"] = args.change
        if args.soak:
            values["monitoring_observation_seconds"] = 1800
        command.extend(["--extra-vars", json.dumps(values)])
        environment = {name: value for name, value in os.environ.items() if not name.startswith("ANSIBLE_")}
        environment["ANSIBLE_CONFIG"] = str(ROOT / "ansible.cfg")
        return subprocess.call(command, cwd=ROOT, env=environment)
    except (OSError, ValueError, PackageNotFoundError):
        # Inventory parse failures can contain inventory values.
        parser.exit(2, "Controller, path, inventory or selection check failed. Review the protected operator runbook.\n")
    except Exception:
        parser.exit(2, "Unable to validate the controller inputs.\n")


if __name__ == "__main__":
    raise SystemExit(main())
