#!/usr/bin/env python3
"""Self-test for the environment fallback check."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
POSITIVE = ROOT / "fixtures" / "positive"
NEGATIVE = ROOT / "fixtures" / "negative"
failures = 0


def run(check: Path, target: Path, *extra: str) -> tuple[int, dict | None, str]:
    env = os.environ.copy()
    env.pop("HOME", None)
    completed = subprocess.run(
        [sys.executable, "-B", str(check), str(target), *extra],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    report = json.loads(completed.stdout) if completed.stdout.strip() else None
    return completed.returncode, report, completed.stderr


def cell(name: str, assertion: Callable[[], None]) -> None:
    global failures
    try:
        assertion()
    except (AssertionError, OSError, ValueError) as exc:
        failures += 1
        print(f"FAIL: {name}: {exc}")
    else:
        print(f"PASS: {name}")


def positive_report(check: Path = CHECK) -> dict:
    code, report, _ = run(check, POSITIVE, "--forge-version", "1.8.5")
    assert code == 0 and report is not None
    assert report["schema"] == "openwatch.findings.v1"
    return report


def deploy_default_cell(check: Path = CHECK) -> None:
    findings = [
        item for item in positive_report(check)["findings"] if item["file"] == "DeployOwnerDefault.s.sol"
    ]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["code"] == "ENVOR_PRIVILEGED_LIVE_DEFAULT"
    assert finding["severity"] == "HIGH"
    assert finding["sub_reason"] == "DEPLOYER_DEFAULT"
    assert finding["variable"] == "owner" and finding["key"] == "OWNER"
    assert finding["line"] == 8


def gate_cell() -> None:
    findings = [
        item
        for item in positive_report()["findings"]
        if item["file"] == "ForkGate.t.sol" and item["code"] == "ENVOR_TEST_GATE_SILENT_SKIP"
    ]
    assert len(findings) == 2 and {item["severity"] for item in findings} == {"MEDIUM"}


def benign_cell() -> None:
    findings = [
        item for item in positive_report()["findings"] if item["file"] == "GasLimitDefault.s.sol"
    ]
    assert len(findings) == 2
    assert {(item["code"], item["severity"]) for item in findings} == {
        ("ENVOR_BENIGN_DEFAULT", "INFO")
    }


def negative_cell() -> None:
    code, report, _ = run(CHECK, NEGATIVE, "--forge-version", "1.8.5")
    assert code == 0 and report is not None
    assert report["status"] == "pass" and not report["findings"]


def multiline_cell() -> None:
    findings = [
        item
        for item in positive_report()["findings"]
        if item["file"] == "MultiLineTreasury.s.sol"
    ]
    assert len(findings) == 1
    assert findings[0]["code"] == "ENVOR_PRIVILEGED_LIVE_DEFAULT"
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["sub_reason"] == "HARDCODED_ADDRESS_DEFAULT"


def version_cell() -> None:
    _, before, _ = run(CHECK, NEGATIVE, "--forge-version", "1.5.1")
    _, after, _ = run(CHECK, NEGATIVE, "--forge-version", "1.8.5")
    assert before is not None and after is not None
    assert before["toolchain_status"] == "PRE_1_8_5_MALFORMED_FALLS_BACK"
    assert after["toolchain_status"] == "POST_1_8_5_MALFORMED_REVERTS"


def output_path_cell() -> None:
    output = NEGATIVE / "generated" / "report.json"
    code, report, error = run(
        CHECK, NEGATIVE, "--forge-version", "1.8.5", "--output", str(output)
    )
    assert code == 2 and report is None
    assert "output path must not be inside scanned root" in error
    assert not output.exists()


def enforce_cell() -> None:
    positive_code, _, _ = run(CHECK, POSITIVE, "--forge-version", "1.8.5", "--enforce")
    negative_code, _, _ = run(CHECK, NEGATIVE, "--forge-version", "1.8.5", "--enforce")
    assert positive_code == 1 and negative_code == 0


def mutation_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="envor-mutation-") as tmp:
        mutant = Path(tmp) / "check.py"
        shutil.copy2(CHECK, mutant)
        source = mutant.read_text(encoding="utf-8")
        old = 'severity = "HIGH"  # MUTATION_TARGET_PRIVILEGED_LIVE_DEFAULT'
        new = 'severity = "INFO"  # MUTATION_TARGET_PRIVILEGED_LIVE_DEFAULT'
        assert old in source
        mutant.write_text(source.replace(old, new, 1), encoding="utf-8")
        try:
            deploy_default_cell(mutant)
        except AssertionError:
            return
    raise AssertionError("mutated high-severity rule still passed")


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="envor-empty-") as tmp:
        code, report, _ = run(CHECK, Path(tmp), "--forge-version", "1.8.5")
    assert code == 2 and report is not None
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("sensitive address default is high", deploy_default_cell)
cell("inline and assigned test gates are found", gate_cell)
cell("gas and label defaults are informational", benign_cell)
cell("strict environment reads are clean", negative_cell)
cell("multiline address default is high", multiline_cell)
cell("version boundary changes malformed-value behavior", version_cell)
cell("output inside the scanned root is rejected", output_path_cell)
cell("enforcement exits only on a high finding", enforce_cell)
cell("high-severity mutation is caught", mutation_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
