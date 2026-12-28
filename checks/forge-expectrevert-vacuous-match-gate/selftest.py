#!/usr/bin/env python3
"""Run the three unit modules for the expectRevert check."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
import json
import tempfile


ROOT = Path(__file__).resolve().parent
failures = 0
for path in (
    ROOT / "tests" / "test_gate.py",
    ROOT / "tests" / "test_arity_precision.py",
    ROOT / "tests" / "test_floating_channel.py",
):
    completed = subprocess.run(
        [sys.executable, "-B", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode == 0:
        print(f"PASS: {path.name}")
        continue
    failures += 1
    detail = (completed.stderr or completed.stdout).strip().splitlines()
    print(f"FAIL: {path.name}: {detail[-1] if detail else 'test process failed'}")

with tempfile.TemporaryDirectory(prefix="expectrevert-default-") as temporary:
    completed = subprocess.run(
        [
            sys.executable,
            "-B",
            str(ROOT / "check.py"),
            temporary,
            "--forge-version",
            "1.8.3",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
try:
    report = json.loads(completed.stdout)
    assert report["schema"] == "openwatch.findings.v1"
    assert isinstance(report["findings"], list)
except (AssertionError, json.JSONDecodeError, KeyError):
    failures += 1
    print("FAIL: default JSON output")
else:
    print("PASS: default JSON output")

raise SystemExit(1 if failures else 0)
