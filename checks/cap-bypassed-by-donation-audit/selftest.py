#!/usr/bin/env python3
"""Exercise the donation-cap check against its local fixture corpus."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
POSITIVE = HERE / "fixtures" / "positive"
NEGATIVE = HERE / "fixtures" / "negative"
FAILURES = 0


def run(path: Path) -> tuple[subprocess.CompletedProcess[str], dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(path)], capture_output=True, text=True, check=False
    )
    return completed, json.loads(completed.stdout)


def cell(name: str, test: object) -> None:
    global FAILURES
    try:
        test()
    except Exception as exc:
        FAILURES += 1
        print(f"FAIL {name}: {exc}")
    else:
        print(f"PASS {name}")


def expect(path: Path, count: int) -> None:
    completed, report = run(path)
    assert completed.returncode == 0, completed.stderr
    assert report["schema"] == "openwatch.findings.v1"
    assert len(report["findings"]) == count, report
    assert report["status"] == ("review-needed" if count else "no-pattern-matched")


for label, path, count in (
    ("positive capped market", POSITIVE / "CTokenCapOnMint.sol", 1),
    ("positive same-file hook", POSITIVE / "ComptrollerHookMarket.sol", 1),
    ("positive vault cap", POSITIVE / "ERC4626MaxDepositCap.sol", 1),
    ("positive modifier", POSITIVE / "ModifierDepositCap.sol", 1),
    ("negative internal cash", NEGATIVE / "InternalTotalCashMarket.sol", 0),
    ("negative sink recheck", NEGATIVE / "CollateralPathRechecksCap.sol", 0),
    ("negative reserve skim", NEGATIVE / "N01_skim_to_reserves_nonvocab_accounting.sol", 0),
    ("negative borrow recheck", NEGATIVE / "N02_cap_rechecked_in_borrow_consumer.sol", 0),
    ("negative balance delta", NEGATIVE / "N04_balance_delta_nonvocab.sol", 0),
    ("negative virtual accounting", NEGATIVE / "TokenGatedVirtualInternalVault.sol", 0),
):
    cell(label, lambda path=path, count=count: expect(path, count))


def corpus() -> None:
    _completed, report = run(HERE / "fixtures")
    root = HERE / "fixtures"
    expected = {path.relative_to(root).as_posix() for path in POSITIVE.glob("*.sol")}
    negative = {path.relative_to(root).as_posix() for path in NEGATIVE.glob("*.sol")}
    actual = [item["file"] for item in report["findings"]]
    assert set(actual) == expected
    assert len(actual) == len(expected)
    assert not (set(actual) & negative)


cell("complete fixture corpus", corpus)


def earliest_cap_site() -> None:
    _completed, report = run(POSITIVE / "P11_maxDeposit_4626.sol")
    finding = report["findings"][0]
    assert finding["line"] == 10, finding
    assert [site["line"] for site in finding["guarded_entry_path"]] == [10, 14], finding


cell("earliest cap site is stable", earliest_cap_site)


def mutation_probes() -> None:
    spec = importlib.util.spec_from_file_location("cap_check", CHECK)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    results = module._mutation_probe_results()
    assert all(results.values()), results


cell("decision probes", mutation_probes)


def empty_scan() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        completed, report = run(Path(tmp))
    assert completed.returncode != 0
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("empty scan is error", empty_scan)
raise SystemExit(1 if FAILURES else 0)
