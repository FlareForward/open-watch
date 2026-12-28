#!/usr/bin/env python3
"""Self-test for the Contracts Wizard injection check."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "fixtures"
failures = 0


def run(target: Path, legacy: bool = False) -> tuple[int, dict]:
    command = [sys.executable, "-B", str(CHECK)]
    if legacy:
        command.append("scan")
    command.append(str(target))
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    return completed.returncode, json.loads(completed.stdout)


def cell(name: str, assertion: Callable[[], None]) -> None:
    global failures
    try:
        assertion()
    except (AssertionError, OSError, ValueError) as exc:
        failures += 1
        print(f"FAIL: {name}: {exc}")
    else:
        print(f"PASS: {name}")


def dependency_fixture_cell() -> None:
    vulnerable_code, vulnerable = run(FIXTURES / "vulnerable", legacy=True)
    patched_code, patched = run(FIXTURES / "patched")
    assert vulnerable_code == 0 and vulnerable["status"] == "fail"
    assert vulnerable["schema"] == "openwatch.findings.v1"
    finding = vulnerable["findings"][0]
    assert finding["detector_id"] == f"{vulnerable['detector_id']}.vulnerable-dependency"
    assert finding["evidence"]["package"] == "@openzeppelin/wizard"
    assert finding["evidence"]["version"] == "0.10.8"
    assert set(finding) == {"detector_id", "severity", "reason", "localized_step", "evidence"}
    assert patched_code == 0 and patched["status"] == "pass" and not patched["findings"]


def package_lock_cell() -> None:
    lock = {
        "packages": {
            "": {"name": "fixture"},
            "node_modules/@openzeppelin/wizard": {"version": "0.10.8"},
        }
    }
    with tempfile.TemporaryDirectory(prefix="wizard-package-lock-") as tmp:
        Path(tmp, "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        code, report = run(Path(tmp))
    assert code == 0 and report["status"] == "fail"
    assert report["findings"][0]["evidence"]["source"] == "package-lock.json"


def pnpm_lock_cell() -> None:
    text = """lockfileVersion: '9.0'
packages:
  '@openzeppelin/wizard@0.10.8':
    resolution: {}
"""
    with tempfile.TemporaryDirectory(prefix="wizard-pnpm-lock-") as tmp:
        Path(tmp, "pnpm-lock.yaml").write_text(text, encoding="utf-8")
        code, report = run(Path(tmp))
    assert code == 0 and report["status"] == "fail"
    assert report["findings"][0]["evidence"]["source"] == "pnpm-lock.yaml"


def yarn_lock_cell() -> None:
    text = '"@openzeppelin/wizard@^0.10.8":\n  version "0.10.8"\n'
    with tempfile.TemporaryDirectory(prefix="wizard-yarn-lock-") as tmp:
        Path(tmp, "yarn.lock").write_text(text, encoding="utf-8")
        code, report = run(Path(tmp))
    assert code == 0 and report["status"] == "fail"
    assert report["findings"][0]["evidence"]["source"] == "yarn.lock"


def scaffold_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="wizard-scaffold-") as tmp:
        root = Path(tmp)
        (root / "package.json").write_text('{"name":"fixture"}\n', encoding="utf-8")
        (root / "generated.ts").write_text(
            '// OpenZeppelin Contracts Wizard\nconst config = {name: "Token;touch"};\n',
            encoding="utf-8",
        )
        code, report = run(root)
    assert code == 0 and report["status"] == "fail"
    finding = report["findings"][0]
    assert finding["detector_id"].endswith(".suspicious-generated-scaffold")
    assert finding["severity"] == "medium"
    assert finding["evidence"]["matched_value"] == "Token;touch"


def no_manifest_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="wizard-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2 and report["status"] == "error"
    assert report["errors"] == ["no package manifest found"]


def readonly_cell() -> None:
    paths = sorted(FIXTURES.rglob("*"))
    files = [path for path in paths if path.is_file()]
    before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
    run(FIXTURES / "vulnerable")
    run(FIXTURES / "patched")
    after = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
    assert before == after


cell("vulnerable and patched package fixtures are distinguished", dependency_fixture_cell)
cell("package lock dependencies are scanned", package_lock_cell)
cell("pnpm lock dependencies are scanned", pnpm_lock_cell)
cell("yarn lock dependencies are scanned", yarn_lock_cell)
cell("suspicious generated scaffold is reported", scaffold_cell)
cell("folder without a package manifest is an error", no_manifest_cell)
cell("fixture bytes remain unchanged", readonly_cell)
raise SystemExit(1 if failures else 0)
