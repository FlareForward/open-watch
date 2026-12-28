#!/usr/bin/env python3
"""Exercise Vyper pin parsing and offline advisory matching."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path


CHECK_ROOT = Path(__file__).resolve().parent
CHECK = CHECK_ROOT / "check.py"
FIXTURES = CHECK_ROOT / "fixtures"
DATA = CHECK_ROOT / "data" / "advisories.json"


def run(fixture: str, *flags: str) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, str(CHECK), str(FIXTURES / fixture), *flags],
        cwd=CHECK_ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    return completed.returncode, json.loads(completed.stdout)


def cell(label: str, ok: bool) -> bool:
    print(f"{'PASS' if ok else 'FAIL'} {label}")
    return ok


def load_check_module():
    spec = importlib.util.spec_from_file_location("vyper_pin_check", CHECK)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load check.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main() -> int:
    snapshot = json.loads(DATA.read_text(encoding="utf-8"))
    affected_code, affected = run("pin-0.4.1")
    no_pin_code, no_pin = run("no-pin")
    no_vyper_code, no_vyper = run("no-vyper")
    parser_reports = [run(name)[1] for name in ("pragma-pin", "pyproject-pin", "requirements-pin", "ape-pin", "foundry-pin")]
    enforce_code, _ = run("pin-0.4.1", "--enforce")
    module = load_check_module()
    version = module.Version

    checks = [
        cell(
            "snapshot shape",
            snapshot["snapshot"]["entry_count"] == 54
            and len(snapshot["advisories"]) == 54
            and snapshot["snapshot"]["fetch_date"] == "2026-10-16",
        ),
        cell(
            "affected pin",
            affected_code == 0
            and affected["schema"] == "openwatch.findings.v1"
            and affected["status"] == "AFFECTED"
            and bool(affected["findings"]),
        ),
        cell(
            "range-only declaration",
            no_pin_code == 0 and no_pin["status"] == "NO_PIN_FOUND",
        ),
        cell(
            "empty Vyper scope",
            no_vyper_code == 0 and no_vyper["status"] == "NO_VYPER_FILES_FOUND",
        ),
        cell(
            "supported pin files",
            all(
                report["status"] == "AFFECTED"
                and [pin["version"] for pin in report["snapshot"]["pins"]] == ["0.4.1"]
                for report in parser_reports
            ),
        ),
        cell(
            "prerelease ordering",
            version.parse("0.4.0b1") < version.parse("0.4.0")
            and version.parse("0.1.0b17") > version.parse("0.1.0b16"),
        ),
        cell("enforcement exit", enforce_code == 1),
    ]
    return 0 if all(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
