#!/usr/bin/env python3
"""Self-test for the shared-delta account netting check."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
POS_REBALANCE = ROOT / "fixtures" / "positive" / "RebalanceInBeforeSwapTakePair.sol"
POS_CLOSE = ROOT / "fixtures" / "positive" / "CloseCurrencyInAfterSwap.sol"
NEG_KEEPER = ROOT / "fixtures" / "negative" / "KeeperRebalanceOwnUnlock.sol"
failures = 0


def run(target: Path, *flags: str) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), *flags, str(target)],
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


def findings(target: Path) -> list[dict]:
    code, report = run(target)
    assert code == 0, report
    assert report["schema"] == "openwatch.findings.v1"
    return report["findings"]


rebalance = findings(POS_REBALANCE)
cell(
    "beforeSwap to TAKE_PAIR reports high SDN-001",
    lambda: (
        None
        if any(item.get("rule_id") == "SDN-001" and item.get("severity") == "HIGH" for item in rebalance)
        else (_ for _ in ()).throw(AssertionError(rebalance))
    ),
)
cell(
    "swap callback finding includes SDN-003",
    lambda: (
        None
        if any("SDN-003" in item.get("escalators", []) for item in rebalance)
        else (_ for _ in ()).throw(AssertionError(rebalance))
    ),
)
cell(
    "afterSwap to CLOSE_CURRENCY reports high SDN-001",
    lambda: (
        None
        if any(item.get("rule_id") == "SDN-001" and item.get("severity") == "HIGH" for item in findings(POS_CLOSE))
        else (_ for _ in ()).throw(AssertionError("missing SDN-001"))
    ),
)
cell(
    "keeper-owned unlock has no high finding",
    lambda: (
        None
        if not any(item.get("severity") == "HIGH" for item in findings(NEG_KEEPER))
        else (_ for _ in ()).throw(AssertionError("unexpected high finding"))
    ),
)


def inline_callback_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="shared-delta-") as tmp:
        mutated = Path(tmp) / "KeeperRebalanceInBeforeSwap.sol"
        source = NEG_KEEPER.read_text(encoding="utf-8")
        old = """    function beforeSwap(address, bytes calldata) external returns (bytes4) {
        return this.beforeSwap.selector;
    }
"""
        new = """    function beforeSwap(address, bytes calldata) external returns (bytes4) {
        reBalance();
        return this.beforeSwap.selector;
    }
"""
        assert old in source
        mutated.write_text(source.replace(old, new), encoding="utf-8")
        assert any(item.get("rule_id") == "SDN-001" for item in findings(mutated))


cell("inlining rebalance into callback produces SDN-001", inline_callback_cell)


def enforce_cell() -> None:
    code, report = run(POS_REBALANCE, "--enforce")
    assert code == 1, report


cell("enforce fails on a high finding", enforce_cell)


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="shared-delta-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code != 0
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
