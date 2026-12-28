#!/usr/bin/env python3
"""Run the event/state regression modules with bare Python."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
import json


HERE = Path(__file__).resolve().parent
FAILURES = 0

for test_file in (HERE / "scripts" / "test_detect.py", HERE / "scripts" / "test_esd003_mapping.py"):
    completed = subprocess.run(
        [sys.executable, "-B", str(test_file), "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode:
        FAILURES += 1
        detail = (completed.stderr or completed.stdout).strip().splitlines()[-1]
        print(f"FAIL {test_file.stem}: {detail}")
    else:
        print(f"PASS {test_file.stem}")

completed = subprocess.run(
    [sys.executable, "-B", str(HERE / "check.py"), str(HERE / "scripts")],
    capture_output=True,
    text=True,
    check=False,
)
try:
    report = json.loads(completed.stdout)
    assert report["schema"] == "openwatch.findings.v1"
    assert isinstance(report["findings"], list)
except (AssertionError, json.JSONDecodeError, KeyError):
    FAILURES += 1
    print("FAIL default JSON output")
else:
    print("PASS default JSON output")

raise SystemExit(1 if FAILURES else 0)
