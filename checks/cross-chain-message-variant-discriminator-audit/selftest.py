#!/usr/bin/env python3
"""Self-test for the message variant discriminator check."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "fixtures"
EXPECTED = {
    "ConfirmedBridgeStylePositive.sol": 1,
    "GenericAttestationRelayPositive.sol": 1,
    "ManualSliceParsingPositive.sol": 1,
    "InlineAssemblyParsingPositive.sol": 1,
    "EndorsesVerifierPositive.sol": 1,
    "OkToReleaseVerifierPositive.sol": 1,
    "DistinctDomainBindingNegative.sol": 0,
    "EIP712VariantBindingNegative.sol": 0,
    "InlineAssemblyGuardedNegative.sol": 0,
    "InformationalFlagsNegative.sol": 0,
    "SeparateEntrypointsNegative.sol": 0,
    "UnrelatedAssemblyNegative.sol": 0,
    "UnrelatedBoolGuardNegative.sol": 0,
    "UngatedVerificationResultNegative.sol": 0,
    "ViewOrEventOnlyDecoderNegative.sol": 0,
}
failures = 0


def run(target: Path) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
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


def fixture_cell(name: str, expected: int) -> None:
    code, report = run(FIXTURES / name)
    assert report["schema"] == "openwatch.findings.v1"
    assert report["summary"]["finding_count"] == expected, report
    assert code == (2 if expected else 0), report


cell("fixture inventory is complete", lambda: (None if {path.name for path in FIXTURES.glob("*.sol")} == set(EXPECTED) else (_ for _ in ()).throw(AssertionError("fixture inventory changed"))))
for fixture_name, expected_count in EXPECTED.items():
    cell(f"{fixture_name} finding count is {expected_count}", lambda name=fixture_name, count=expected_count: fixture_cell(name, count))


def source_safety_cell() -> None:
    tree = ast.parse(CHECK.read_text(encoding="utf-8"))
    blocked_imports = {"socket", "urllib", "http", "requests", "ftplib", "telnetlib", "webbrowser"}
    blocked_calls = {"eval", "exec", "compile", "__import__"}
    blocked_attrs = {"system", "popen", "spawn", "execv", "execve"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(alias.name.split(".", 1)[0] in blocked_imports for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".", 1)[0] not in blocked_imports
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in blocked_calls
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in blocked_attrs


cell("source has no network or dynamic execution primitive", source_safety_cell)


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="variant-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code != 0
    assert report["status"] == "error"
    assert report["errors"]


cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
