#!/usr/bin/env python3
"""Self-test for the verification cache key underbinding check."""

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


def run(target: Path, *extra: str) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target), *extra],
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


def high_cell(filename: str, omissions: set[str]) -> None:
    code, report = run(FIXTURES / filename)
    assert code == 0 and report["status"] == "FINDINGS_PRESENT"
    assert report["schema"] == "openwatch.findings.v1"
    assert report["summary"]["candidate_functions_examined"] > 0
    assert report["summary"]["finding_count"] > 0
    observed = set().union(*(set(item["omitted_in_scope_inputs"]) for item in report["findings"]))
    assert omissions <= observed
    enforce_code, _ = run(FIXTURES / filename, "--enforce")
    assert enforce_code != 0


def clean_cell(filename: str) -> None:
    code, report = run(FIXTURES / filename)
    assert code == 0 and report["status"] == "SOURCES_CHECKED"
    assert report["summary"]["candidate_functions_examined"] > 0
    assert not report["findings"] and not report["errors"]


cell("element-shaped key omissions are reported", lambda: high_cell("tp_elements_shape.sol", {"assetCommitment", "scriptPubKey"}))
cell("token omission is reported", lambda: high_cell("tp_token_asset_omitted.sol", {"token"}))
cell("fully bound cache is clean", lambda: clean_cell("tn_fully_bound_cache.sol"))
cell("replay rejection is clean", lambda: clean_cell("tn_replay_guard_hit_reverts.sol"))
cell("non-short-circuit hit is clean", lambda: clean_cell("tn_cache_hit_no_short_circuit.sol"))


def unresolvable_cell() -> None:
    code, report = run(FIXTURES / "error_unresolvable_key.sol")
    assert code == 0 and report["status"] == "ERRORS_PRESENT"
    assert report["summary"]["error_count"] == 1
    assert report["results"][0]["status"] == "VCU-002 CACHE_KEY_UNRESOLVABLE"
    enforce_code, _ = run(FIXTURES / "error_unresolvable_key.sol", "--enforce")
    assert enforce_code != 0


def no_candidates_cell() -> None:
    code, report = run(FIXTURES / "no_candidates.sol")
    assert code == 0 and report["status"] == "NO_CANDIDATES_FOUND"
    assert report["summary"]["candidate_functions_examined"] == 0


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="cache-key-empty-") as tmp:
        code, report = run(Path(tmp))
        enforce_code, _ = run(Path(tmp), "--enforce")
    assert code == 2 and report["status"] == "NO_FILES_SCANNED"
    assert report["summary"]["error_count"] == 1
    assert enforce_code != 0


cell("unresolvable key is an error status", unresolvable_cell)
cell("no candidates keeps its expected status", no_candidates_cell)
cell("empty target is an error status", empty_cell)
raise SystemExit(1 if failures else 0)
