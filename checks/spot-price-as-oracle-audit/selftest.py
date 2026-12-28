#!/usr/bin/env python3
"""Self-test for the spot-price-as-oracle check."""

from __future__ import annotations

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


def run(target: Path) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target), "--json"],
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


def fixture_cell(filename: str, expected_count: int, prefiltered: bool = False) -> None:
    code, report = run(FIXTURES / filename)
    assert code == 0 and report["schema"] == "openwatch.findings.v1"
    assert len(report["findings"]) == expected_count
    assert report["summary"]["files_prefiltered_out"] == int(prefiltered)
    if expected_count:
        assert report["status"] == "review-needed"
        assert all(item["severity"] == "HIGH" and item["read_kind"] == "getReserves" for item in report["findings"])
    else:
        assert report["status"] == "pass"


EXPECTATIONS = {
    "positive.sol": (1, False),
    "generalization-positive.sol": (1, False),
    "lp-oracle-positive.sol": (1, False),
    "router-negative.sol": (0, False),
    "router-shaped-positive.sol": (1, False),
    "twap-negative.sol": (0, True),
    "chainlink-negative.sol": (0, True),
    "vault-share-negative.sol": (0, False),
    "chainlink-negative-scanned.sol": (0, False),
    "twap-negative-scanned.sol": (0, False),
    "chainlink-intrafn-negative.sol": (0, False),
    "chainlink-intrafn-mutant.sol": (1, False),
    "twap-intrafn-negative.sol": (0, False),
    "twap-intrafn-mutant.sol": (1, False),
}
for fixture_name, (count, prefiltered) in EXPECTATIONS.items():
    cell(
        f"{fixture_name} detector result",
        lambda name=fixture_name, expected=count, skipped=prefiltered: fixture_cell(name, expected, skipped),
    )


def router_cell() -> None:
    _, negative = run(FIXTURES / "router-negative.sol")
    _, positive = run(FIXTURES / "router-shaped-positive.sol")
    assert negative["summary"]["router_contracts_suppressed"] == 1
    assert positive["summary"]["router_contracts_suppressed"] == 1
    assert [item["function"] for item in positive["findings"]] == ["borrow"]


def mutation_cell() -> None:
    source = (FIXTURES / "positive.sol").read_text(encoding="utf-8")
    needle = "        (uint112 reserve0, uint112 reserve1,) = pair.getReserves();\n"
    assert needle in source
    mutated_source = source.replace(needle, needle + "        consult();\n", 1)
    with tempfile.TemporaryDirectory(prefix="spot-mutation-") as tmp:
        path = Path(tmp) / "mutated.sol"
        path.write_text(mutated_source, encoding="utf-8")
        _, baseline = run(FIXTURES / "positive.sol")
        _, mutated = run(path)
    assert len(baseline["findings"]) == 1 and not mutated["findings"]


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="spot-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2 and report["status"] == "error"
    assert report["errors"][0]["message"] == "no Solidity files found"


cell("router functions are suppressed without hiding the borrow path", router_cell)
cell("adding an in-function time-weighted guard clears the positive", mutation_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
