#!/usr/bin/env python3
"""Self-test and mutation proof for the ERC-2771 sender check."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
FIXTURES = HERE / "fixtures"


def run(check: Path, target: Path, *flags: str) -> tuple[subprocess.CompletedProcess[str], dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(check), *flags, str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed, json.loads(completed.stdout)


def main() -> int:
    positive_names = {"positive_mixed_resolution.sol", "positive_generalized_relay.sol"}
    for fixture in sorted(FIXTURES.glob("*.sol")):
        completed, report = run(CHECK, fixture)
        expected = "review-needed" if fixture.name in positive_names else "pass"
        assert completed.returncode == 0 and report["schema"] == "openwatch.findings.v1"
        assert report["status"] == expected
        assert bool(report["findings"]) == (expected == "review-needed")
        print(f"PASS: {fixture.name} status={expected} findings={len(report['findings'])}")

    enforced, _ = run(CHECK, FIXTURES / "positive_mixed_resolution.sol", "--enforce")
    assert enforced.returncode == 1
    print("PASS: --enforce blocks a positive fixture")

    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "nested" / "report.json"
        completed, report = run(
            CHECK,
            FIXTURES / "negative_no_forwarder.sol",
            "--report",
            str(report_path),
        )
        assert completed.returncode == 0 and report_path.is_file()
        assert json.loads(report_path.read_text(encoding="utf-8")) == report
        print("PASS: --report writes to the exact requested path")

        empty, empty_report = run(CHECK, Path(tmp) / "empty")
        assert empty.returncode == 0 and empty_report["status"] == "error"
        print("PASS: missing folder is reported as an error in observe mode")

        original = CHECK.read_text(encoding="utf-8")
        marker = "def scan_contract(path: Path, raw: str, contract: ContractInfo) -> list[dict[str, object]]:\n"
        assert marker in original
        mutated_check = Path(tmp) / "mutated_check.py"
        mutated_check.write_text(original.replace(marker, marker + "    return []\n", 1), encoding="utf-8")
        _, baseline = run(CHECK, FIXTURES / "positive_mixed_resolution.sol")
        _, mutated = run(mutated_check, FIXTURES / "positive_mixed_resolution.sol")
        assert len(baseline["findings"]) > len(mutated["findings"])
        assert hashlib.sha256(CHECK.read_bytes()).hexdigest() == hashlib.sha256(original.encode()).hexdigest()
        print("PASS: mutation proof changes the positive result without changing check.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
