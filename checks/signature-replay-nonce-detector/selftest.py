#!/usr/bin/env python3
"""Self-test for the signature replay nonce check."""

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


EXPECTED = {
    "edge_bypassable_deadline_high.sol": "HIGH",
    "edge_mismatched_nonce_slot_medium.sol": "MEDIUM",
    "edge_mismatched_used_hash_medium.sol": "MEDIUM",
    "edge_mixed_recoveries_high.sol": "HIGH",
    "edge_noop_deadline_if_high.sol": "HIGH",
    "edge_noop_nonce_write_medium.sol": "MEDIUM",
    "edge_noop_used_hash_medium.sol": "MEDIUM",
    "edge_partial_nonce_medium.sol": "MEDIUM",
    "edge_reassigned_used_hash_medium.sol": "MEDIUM",
    "edge_unrelated_nonce_state_medium.sol": "MEDIUM",
    "edge_unrelated_used_hash_high.sol": "HIGH",
    "edge_unsigned_deadline_high.sol": "HIGH",
    "negative_deadline_guarded.sol": None,
    "negative_heldout_signature_replay.sol": None,
    "negative_local_helper_nonce_guarded.sol": None,
    "negative_nonce_guarded.sol": None,
    "negative_oz_style_use_nonce_guarded.sol": None,
    "negative_storage_key_hash_only.sol": None,
    "negative_used_hash_guarded.sol": None,
    "positive_canonical_unguarded_meta_tx.sol": "HIGH",
    "positive_deadline_only_low.sol": "LOW",
    "positive_heldout_permit_mint_replay.sol": "HIGH",
    "positive_relay_authorization_generalized.sol": "HIGH",
    "positive_split_vrs_helper_replay.sol": "HIGH",
}


def fixture_cell(filename: str, severity: str | None) -> None:
    code, report = run(FIXTURES / filename)
    assert code == 0 and report["schema"] == "openwatch.findings.v1"
    if severity is None:
        assert report["status"] == "pass" and not report["findings"]
    else:
        assert report["status"] == "review-needed" and len(report["findings"]) == 1
        assert report["findings"][0]["severity"] == severity


for fixture_name, expected_severity in EXPECTED.items():
    cell(
        f"{fixture_name} detector result",
        lambda name=fixture_name, severity=expected_severity: fixture_cell(name, severity),
    )


def population_cell() -> None:
    _, report = run(FIXTURES)
    assert report["summary"]["files_scanned"] == len(EXPECTED)
    assert len(report["findings"]) == sum(value is not None for value in EXPECTED.values())


def mutation_cell() -> None:
    source = (FIXTURES / "negative_nonce_guarded.sol").read_text(encoding="utf-8")
    needle = '        require(nonce == nonces[account]++, "bad nonce");\n'
    assert needle in source
    with tempfile.TemporaryDirectory(prefix="signature-mutation-") as tmp:
        path = Path(tmp) / "mutated.sol"
        path.write_text(source.replace(needle, "", 1), encoding="utf-8")
        _, baseline = run(FIXTURES / "negative_nonce_guarded.sol")
        _, mutated = run(path)
    assert not baseline["findings"] and len(mutated["findings"]) == 1


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="signature-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2 and report["status"] == "error"
    assert report["errors"][0]["message"] == "no Solidity files found"


cell("all declared fixtures are scanned", population_cell)
cell("removing nonce consumption makes the control fail", mutation_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
