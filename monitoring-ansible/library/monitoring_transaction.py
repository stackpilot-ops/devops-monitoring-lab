#!/usr/bin/python
"""Ansible entry point for the monitoring transaction and read-only checks."""

DOCUMENTATION = r"""
module: monitoring_transaction
short_description: Plan and run an approved Linux monitoring transaction
description:
  - Uses a root-only journal, a host lock, verified releases, and synchronous service transitions.
  - Check mode follows the read-only plan path and accepts no credentials.
options:
  action:
    type: str
    required: true
    choices: [plan, apply, validate]
  change:
    type: str
    required: true
    choices: [deploy, rollback, recover, stop]
  target:
    type: str
    required: true
  host:
    type: str
    required: true
  lock:
    type: dict
    required: true
  controller_ready:
    type: bool
    required: true
  files:
    type: dict
    default: {}
  units:
    type: dict
    default: {}
  memory_mib:
    type: int
    default: 1024
  disk_gib:
    type: int
    default: 5
  observation_seconds:
    type: int
    default: 0
    choices: [0, 1800]
  approval:
    type: str
    no_log: true
  credentials:
    type: dict
    no_log: true
"""

EXAMPLES = ""
RETURN = r"""
summary:
  description: Allowlisted planning or validation result.
  type: dict
  returned: always
"""

import os
import re

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils import monitoring_engine as engine


def main():
    module = AnsibleModule(
        argument_spec={
            "action": {"type": "str", "choices": ["plan", "apply", "validate"], "required": True},
            "change": {"type": "str", "choices": ["deploy", "rollback", "recover", "stop"], "required": True},
            "target": {"type": "str", "required": True},
            "host": {"type": "str", "required": True},
            "lock": {"type": "dict", "required": True},
            "controller_ready": {"type": "bool", "required": True},
            "files": {"type": "dict", "default": {}},
            "units": {"type": "dict", "default": {}},
            "memory_mib": {"type": "int", "default": 1024},
            "disk_gib": {"type": "int", "default": 5},
            "observation_seconds": {"type": "int", "default": 0, "choices": [0, 1800]},
            "approval": {"type": "str", "no_log": True},
            "credentials": {"type": "dict", "no_log": True},
        },
        supports_check_mode=True,
    )
    params = module.params
    try:
        engine.require(os.geteuid() == 0, "root-inspection-required")
        engine.require(re.fullmatch(r"[a-z][a-z0-9-]{0,62}", params["target"])
                       and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", params["host"]),
                       "invalid-target-identity")
        engine.require(not params["credentials"] or (params["action"] == "apply" and not module.check_mode),
                       "credentials-forbidden-in-read-only-mode")
        engine.require_platform()
        if params["action"] == "validate" and not module.check_mode:
            changed, summary = False, engine.validate(params)
        elif params["action"] == "apply" and not module.check_mode:
            changed, summary = engine.apply(params)
        else:
            changed = False
            summary, _, _ = engine.make_plan(params)
    except engine.GateError as error:
        status = str(error)
        module.fail_json(msg=status, summary={"status": status})
    except Exception:
        # Exceptions may contain payload values or absolute private paths.
        module.fail_json(msg="monitoring-transaction-error", summary={"status": "monitoring-transaction-error"})
    else:
        module.exit_json(changed=changed, summary=summary)


if __name__ == "__main__":
    main()
