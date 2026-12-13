"""Install the controller from the exact publisher wheels in the project lock."""

import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import urllib.parse
import urllib.request
import venv


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        raise ValueError(f"Unexpected redirect while fetching {request.full_url}")


def verify_wheel(data, row):
    if len(data) != row["bytes"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
        raise ValueError(f"Wheel size or digest mismatch: {row['filename']}")


def stage_wheels(rows, wheelhouse):
    opener = urllib.request.build_opener(NoRedirect())
    for row in rows:
        basename = row["filename"]
        url = urllib.parse.urlsplit(row["url"])
        if (
            not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*\.whl", basename)
            or url.scheme != "https"
            or url.netloc != "files.pythonhosted.org"
            or not url.path.startswith("/packages/")
            or Path(url.path).name != basename
            or row["bytes"] <= 0
            or not re.fullmatch(r"[a-f0-9]{64}", row["sha256"])
        ):
            raise ValueError(f"Invalid wheel lock row: {row['name']}")

        target = wheelhouse / basename
        if target.exists():
            verify_wheel(target.read_bytes(), row)
        else:
            with opener.open(row["url"], timeout=30) as response:
                data = response.read(row["bytes"] + 1)
            verify_wheel(data, row)
            target.write_bytes(data)


def main():
    lock = json.loads(Path("requirements-controller.lock").read_text(encoding="utf-8"))
    rows = lock["wheels"]
    expected = lock["python"]["version"]
    if (
        lock["status"] != "resolved"
        or lock["platform"] != "linux-amd64-glibc"
        or sys.platform != "linux"
        or platform.machine() != "x86_64"
        or platform.libc_ver()[0] != "glibc"
        or platform.python_implementation() != "CPython"
        or platform.python_version() != expected
    ):
        raise SystemExit(f"Use the locked Linux x86-64 glibc CPython {expected}")
    if len(rows) != 9 or len({row["name"].lower() for row in rows}) != len(rows):
        raise ValueError("Expected nine distinct controller dependencies")

    wheelhouse = Path(sys.argv[1]).resolve()
    work = Path(".work").resolve()
    if not wheelhouse.is_relative_to(work):
        raise ValueError("Keep the wheel cache under monitoring-ansible/.work")
    wheelhouse.mkdir(parents=True, exist_ok=True)
    stage_wheels(rows, wheelhouse)
    requirements = work / "requirements-hashed.txt"
    requirements.write_text(
        "".join(f"{row['name']}=={row['version']} --hash=sha256:{row['sha256']}\n" for row in rows),
        encoding="utf-8",
    )

    venv.EnvBuilder(with_pip=True).create(".venv")
    py = ".venv/bin/python"
    pip = [py, "-m", "pip", "--isolated", "--disable-pip-version-check"]
    subprocess.run(
        [*pip, "install", "--no-index", "--only-binary=:all:", "--require-hashes",
         "--find-links", str(wheelhouse), "-r", str(requirements)],
        check=True,
    )
    subprocess.run([*pip, "check"], check=True)
    subprocess.run([".venv/bin/ansible-playbook", "--version"], check=True)


if __name__ == "__main__":
    main()
