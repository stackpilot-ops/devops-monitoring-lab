#!/usr/bin/env python3
"""Verify previously acquired archives without network access or installation."""

import argparse
import json
from pathlib import Path
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "module_utils"))
from monitoring_engine import extract_archive, file_hash, locked_artifacts, require


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path, help="directory with the exact locked archive basenames")
    parser.add_argument("--scratch", type=Path, help="existing private directory for optional layout checks")
    args = parser.parse_args()
    artifacts, blockers = locked_artifacts(json.loads((ROOT / "artifacts.lock.yml").read_text()))
    require(not blockers, "artifact-lock-unresolved")
    for name, artifact in artifacts.items():
        path = args.cache / artifact["filename"]
        require(path.is_file() and not path.is_symlink() and path.stat().st_size == artifact["bytes"],
                "missing-file-or-size-mismatch-" + name)
        require(file_hash(path) == artifact["sha256"], "checksum-mismatch-" + name)
        if args.scratch:
            with tempfile.TemporaryDirectory(prefix="monitoring-layout-", dir=args.scratch) as area:
                root = Path(area)
                with path.open("rb") as stream:
                    extract_archive(stream, root, artifact["archive_root"], ("bin/node",) if name == "node" else ())
                require(all((root / p).is_file() and (root / p).stat().st_mode & 0o111 for p in artifact["executables"]),
                        "layout-mismatch-" + name)
        print(f"{name} {artifact['version']} bytes and SHA-256 verified" + (" with layout" if args.scratch else ""))


if __name__ == "__main__":
    main()
