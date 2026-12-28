#!/usr/bin/env python3
"""Exercise blocking, clean, and empty OWASP coverage reports."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


CHECK_ROOT = Path(__file__).resolve().parent
CHECK = CHECK_ROOT / "check.py"
FIXTURES = CHECK_ROOT / "fixtures"

ADVISORY_SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Advisory {
    uint256 public fee;

    function setFee(uint256 value) external {
        fee = value;
    }
}
"""


def run(target: Path) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, str(CHECK), str(target)],
        cwd=CHECK_ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    return completed.returncode, json.loads(completed.stdout)


def result(label: str, ok: bool) -> bool:
    print(f"{'PASS' if ok else 'FAIL'} {label}")
    return ok


def main() -> int:
    upgrade_code, upgrade = run(FIXTURES / "upgradeable")
    upgrade_rows = {row["id"]: row for row in upgrade["categories"]}
    plain_code, plain = run(FIXTURES / "plain")
    with tempfile.TemporaryDirectory() as temporary:
        empty_code, empty = run(Path(temporary))
    with tempfile.TemporaryDirectory() as temporary:
        (Path(temporary) / "Advisory.sol").write_text(ADVISORY_SOURCE, encoding="utf-8")
        advisory_code, advisory = run(Path(temporary))

    checks = [
        result(
            "upgradeable contract blocks SC10",
            upgrade_code == 1
            and upgrade["status"] == "fail"
            and len(upgrade["categories"]) == 10
            and [row["id"] for row in upgrade["findings"]] == ["SC01", "SC10"]
            and len(upgrade["cleared"]) == 8
            and all(row.get("why") and "verdict" not in row for row in upgrade["cleared"])
            and upgrade_rows["SC10"]["status"] == "FAIL",
        ),
        result(
            "plain contract passes",
            plain_code == 0
            and plain["status"] == "pass"
            and len(plain["categories"]) == 10
            and not plain["findings"]
            and len(plain["cleared"]) == 10,
        ),
        result(
            "a signal that does not block is still a finding and never cleared",
            advisory_code == 0
            and [row["id"] for row in advisory["findings"]] == ["SC01"]
            and not advisory["findings"][0]["gate_blocking"]
            and "SC01" not in {row["id"] for row in advisory["cleared"]}
            and all(row["status"] in {"PASS", "N-A"} and not row["evidence"] for row in advisory["cleared"]),
        ),
        result(
            "empty folder is an error",
            empty_code == 2
            and empty["status"] == "error"
            and empty["errors"] == ["no Solidity files found"],
        ),
    ]
    return 0 if all(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
