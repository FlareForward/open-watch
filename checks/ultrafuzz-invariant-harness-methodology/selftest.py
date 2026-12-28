#!/usr/bin/env python3
"""Structural and detector self-test for the harness methodology."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"


def run(target: Path) -> tuple[subprocess.CompletedProcess[str], dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed, json.loads(completed.stdout)


def main() -> int:
    readme = (HERE / "README.md").read_text(encoding="utf-8")
    for heading in ("Phase 1: Setup", "Phase 2: Properties", "Phase 3: Strategies", "Phase 4: Review"):
        assert heading in readme
    assert "https://blog.monad.xyz/blog/ultrafuzz" in readme and "2026-06-18" in readme
    print("PASS: methodology phases and public source are present")

    lenses = (HERE / "references" / "property-lens-catalog.md").read_text(encoding="utf-8")
    entries = re.split(r"(?=^## Lens: )", lenses, flags=re.MULTILINE)[1:]
    assert len(entries) >= 8 and all("Solidity invariant example:" in entry for entry in entries)
    print(f"PASS: property lenses={len(entries)} with examples")

    strategies = (HERE / "references" / "named-strategies.md").read_text(encoding="utf-8")
    assert len(re.findall(r"^## Strategy: ", strategies, re.MULTILINE)) >= 12
    print("PASS: named strategies count is at least 12")

    scaffold = (HERE / "references" / "base-fixture-scaffold.md").read_text(encoding="utf-8")
    assert "Echidna inheritance" in scaffold and "Medusa inheritance" in scaffold
    print("PASS: scaffold names both fuzzers")

    completed, report = run(HERE / "fixtures" / "positive")
    covered = {row["lens"] for row in report["lenses"] if row["covered"]}
    assert completed.returncode == 0 and report["status"] == "review"
    assert {"Conservation / Accounting", "Access Control", "Round Trip"} <= covered
    print("PASS: positive harness covers the three named lenses")

    with tempfile.TemporaryDirectory() as tmp:
        plain = Path(tmp) / "Plain.sol"
        plain.write_text(
            "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.24;\ncontract Plain { function value() external pure returns (uint256) { return 1; } }\n",
            encoding="utf-8",
        )
        completed, report = run(Path(tmp))
        assert completed.returncode == 2 and report["status"] == "error"
        print("PASS: plain contract folder without a harness is an error")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
