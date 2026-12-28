#!/usr/bin/env python3
"""Self-test for the NFT mint and sale lifecycle check."""

from __future__ import annotations

import hashlib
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


def report_for(filename: str) -> dict:
    code, report = run(FIXTURES / filename)
    assert code == 0
    assert report["schema"] == "openwatch.findings.v1"
    return report


def rule_cell(filename: str, rule: str, present: bool) -> None:
    hits = [item for item in report_for(filename)["findings"] if item["rule"] == rule]
    assert bool(hits) is present, f"expected present={present}, got {len(hits)} matches"


def severity_cell(filename: str, rule: str, severity: str) -> None:
    hits = [item for item in report_for(filename)["findings"] if item["rule"] == rule]
    assert hits
    assert {item["severity"] for item in hits} == {severity}


def clean_cell(filename: str) -> None:
    report = report_for(filename)
    assert report["status"] == "pass"
    assert not report["findings"]


RULE_EXPECTATIONS = (
    ("Vulnerable.sol", "SUPPLY-CAP-BYPASS", True),
    ("Vulnerable.sol", "MINT-PAYMENT-BYPASS", True),
    ("Vulnerable.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", True),
    ("Vulnerable.sol", "ONE-WAY-LIFECYCLE-NOT-GUARDED", True),
    ("Vulnerable.sol", "REINITIALIZATION", True),
    ("NovelOffByOne.sol", "SUPPLY-CAP-BYPASS", True),
    ("MappingPriceMint.sol", "MINT-PAYMENT-BYPASS", False),
    ("OZInitializer.sol", "REINITIALIZATION", False),
    ("OneWayFlipBack.sol", "ONE-WAY-LIFECYCLE-NOT-GUARDED", True),
    ("OneWayFlipBack.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", False),
    ("OneWayFlipBack.sol", "SUPPLY-CAP-BYPASS", False),
    ("RevertStyleGuard.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", False),
    ("CustomModifierGuard.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", False),
    ("PausableOnlySetter.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", False),
    ("UnguardedSetter.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", True),
    ("EmptyNamedModifier.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", False),
    ("GuardHelperVariable.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", False),
    ("GuardMsgSenderHelperFn.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", False),
    ("TrulyUnguardedNovel.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", True),
    ("SealedFlipBack.sol", "ONE-WAY-LIFECYCLE-NOT-GUARDED", True),
    ("LockedFlipBack.sol", "ONE-WAY-LIFECYCLE-NOT-GUARDED", True),
    ("PaymentIfRevert.sol", "MINT-PAYMENT-BYPASS", False),
    ("RevealedOnlyMint.sol", "ONE-WAY-LIFECYCLE-NOT-GUARDED", False),
    ("InlineMutexMint.sol", "ONE-WAY-LIFECYCLE-NOT-GUARDED", False),
    ("IfElseRevertGuard.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", True),
)
for fixture_name, rule_name, expected in RULE_EXPECTATIONS:
    cell(
        f"{fixture_name} {rule_name} present={expected}",
        lambda name=fixture_name, rule=rule_name, present=expected: rule_cell(name, rule, present),
    )


for fixture_name in (
    "Safe.sol",
    "PlainERC20.sol",
    "OwnableGuarded.sol",
    "PaidMintGuarded.sol",
    "MappingPriceMint.sol",
    "OZInitializer.sol",
    "PausableModifierMint.sol",
    "RevertStyleGuard.sol",
    "CustomModifierGuard.sol",
    "PausableOnlySetter.sol",
    "ResolvableRealGuard.sol",
    "EmptyNamedModifier.sol",
    "GuardHelperVariable.sol",
    "GuardMsgSenderHelperFn.sol",
    "PaymentIfRevert.sol",
    "RevealedOnlyMint.sol",
    "InlineMutexMint.sol",
):
    cell(f"{fixture_name} is clean", lambda name=fixture_name: clean_cell(name))


def unguarded_setter_cell() -> None:
    findings = report_for("UnguardedSetter.sol")["findings"]
    guarded = [
        item for item in findings if item["rule"] == "PRIVILEGED-FN-MISSING-ACCESS-CONTROL"
    ]
    assert sorted(item["function"] for item in guarded) == ["setBaseURI", "withdraw"]
    assert len(guarded) == len(findings)


cell("both unguarded setter functions are localized", unguarded_setter_cell)

SEVERITY_EXPECTATIONS = (
    ("IfElseRevertGuard.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", "INFO"),
    ("UnguardedSetter.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", "INFO"),
    ("Vulnerable.sol", "PRIVILEGED-FN-MISSING-ACCESS-CONTROL", "INFO"),
    ("OneWayFlipBack.sol", "ONE-WAY-LIFECYCLE-NOT-GUARDED", "INFO"),
    ("Vulnerable.sol", "ONE-WAY-LIFECYCLE-NOT-GUARDED", "INFO"),
    ("Vulnerable.sol", "SUPPLY-CAP-BYPASS", "HIGH"),
    ("Vulnerable.sol", "MINT-PAYMENT-BYPASS", "HIGH"),
    ("Vulnerable.sol", "REINITIALIZATION", "HIGH"),
    ("NovelOffByOne.sol", "SUPPLY-CAP-BYPASS", "HIGH"),
)
for fixture_name, rule_name, expected_severity in SEVERITY_EXPECTATIONS:
    cell(
        f"{fixture_name} {rule_name} severity={expected_severity}",
        lambda name=fixture_name, rule=rule_name, severity=expected_severity: severity_cell(
            name, rule, severity
        ),
    )


def no_network_cell() -> None:
    source = CHECK.read_text(encoding="utf-8")
    for token in ("socket", "urllib", "http", "requests", "curl", "subprocess"):
        assert token not in source


def readonly_cell() -> None:
    fixtures = sorted(FIXTURES.glob("*.sol"))
    before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in fixtures}
    for path in fixtures:
        run(path)
    after = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in fixtures}
    assert before == after


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="nft-lifecycle-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("source has no network-capable token", no_network_cell)
cell("fixture bytes remain unchanged", readonly_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
