#!/usr/bin/env python3
"""Exercise the guarded delegatecall discriminator."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "fixtures"


def load_check_module():
    spec = importlib.util.spec_from_file_location("delegatecall_check", CHECK)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load check.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def run_check(
    target: Path,
    *flags: str,
    script: Path = CHECK,
    cwd: Path,
    environment: dict[str, str] | None = None,
) -> tuple[int, dict[str, object]]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if environment:
        env.update(environment)
    completed = subprocess.run(
        [sys.executable, "-B", str(script), str(target), *flags],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if not completed.stdout.strip():
        raise AssertionError(f"check printed no JSON: {completed.stderr}")
    return completed.returncode, json.loads(completed.stdout)


def cell(label: str, test: Callable[[], None]) -> None:
    try:
        test()
    except Exception:
        print(f"FAIL {label}")
        raise
    print(f"PASS {label}")


def skip(label: str, reason: str) -> None:
    print(f"SKIPPED ({reason}) {label}")


def finding_counts(report: dict[str, object]) -> tuple[int, int]:
    findings = report.get("findings", [])
    high = sum(item.get("severity") in {"HIGH", "CRITICAL"} for item in findings)
    return len(findings), high


def main() -> int:
    sys.dont_write_bytecode = True
    module = load_check_module()
    slither_available = module._slither_python() is not None
    solc_available = bool(module._find_solcs())
    reason = "no slither" if not slither_available else "no solc" if not solc_available else ""

    cases = {
        "negative immutable or constant target": (FIXTURES / "negative_constant_immutable_target.sol", 0, 0),
        "negative mapping target": (FIXTURES / "negative_allowlist_mapping_target.sol", 0, 0),
        "negative registry target": (FIXTURES / "negative_admin_registry_target.sol", 0, 0),
        "positive caller-guarded parameter target": (FIXTURES / "positive_only_owner_parameter_target.sol", 1, 1),
        "positive unguarded parameter target": (FIXTURES / "positive_unguarded_parameter_target.sol", 1, 1),
        "paired positive": (FIXTURES / "pair" / "positive.sol", 1, 1),
        "paired negative": (FIXTURES / "pair" / "negative.sol", 0, 0),
    }

    with tempfile.TemporaryDirectory(prefix="delegatecall-selftest-") as temporary:
        work = Path(temporary)

        def empty_and_missing() -> None:
            empty = work / "empty"
            empty.mkdir()
            for target in (empty, work / "missing"):
                code, report = run_check(target, cwd=work)
                gated, _ = run_check(target, "--enforce", cwd=work)
                assert code == 0 and gated == 1 and report["status"] == "error"

        cell("empty folder and missing target errors", empty_and_missing)

        if module._python_can_import_slither(Path(sys.executable)):
            skip("unavailable Slither document", "current python has slither")
        else:
            def unavailable_slither() -> None:
                code, report = run_check(
                    FIXTURES / "pair" / "negative.sol",
                    cwd=work,
                    environment={"OPENWATCH_SLITHER_PYTHON": sys.executable, "PYTHONPATH": ""},
                )
                gated, _ = run_check(
                    FIXTURES / "pair" / "negative.sol",
                    "--enforce",
                    cwd=work,
                    environment={"OPENWATCH_SLITHER_PYTHON": sys.executable, "PYTHONPATH": ""},
                )
                assert code == 0 and gated == 1
                assert report["status"] == "SLITHER_UNAVAILABLE"
                assert "OPENWATCH_SLITHER_PYTHON" in report["errors"][0]
                assert "slither-analyzer" in report["errors"][0]

            cell("unavailable Slither document", unavailable_slither)

        def no_write() -> None:
            before = {
                path: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in FIXTURES.rglob("*")
                if path.is_file()
            }
            run_check(FIXTURES, cwd=work)
            after = {
                path: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in FIXTURES.rglob("*")
                if path.is_file()
            }
            assert before == after

        cell("target remains unchanged", no_write)

        dependent_labels = [
            "schema contract",
            *(f"fixture {label}" for label in cases),
            "findings outrank per-file errors",
            "destination-decision mutation proof",
            "unavailable compiler error verdict",
        ]
        if reason:
            for label in dependent_labels:
                skip(label, reason)
            return 0

        reports: dict[str, dict[str, object]] = {}
        for label, (fixture, minimum, minimum_high) in cases.items():
            def assert_case(
                label: str = label,
                fixture: Path = fixture,
                minimum: int = minimum,
                minimum_high: int = minimum_high,
            ) -> None:
                code, report = run_check(fixture, "--json", cwd=work)
                total, high = finding_counts(report)
                assert code == 0 and not report["errors"]
                if minimum:
                    assert total >= minimum and high >= minimum_high
                else:
                    assert total == 0
                reports[label] = report

            cell(f"fixture {label}", assert_case)

        def schema_contract() -> None:
            report = reports["paired positive"]
            assert report["schema"] == "openwatch.findings.v1"
            assert {"detector", "schema", "findings", "errors", "summary", "status"} <= set(report)
            for finding in report["findings"]:
                assert isinstance(finding.get("line"), int) and finding["line"] > 0
                assert finding.get("reason")
                assert finding.get("severity") in {"HIGH", "CRITICAL", "MEDIUM", "LOW", "INFO"}

        cell("schema contract", schema_contract)

        def mixed_findings_and_error() -> None:
            mixed = work / "mixed"
            mixed.mkdir()
            (mixed / "Positive.sol").write_bytes(
                (FIXTURES / "positive_unguarded_parameter_target.sol").read_bytes()
            )
            (mixed / "Broken.sol").write_text(
                "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
            )
            _, report = run_check(mixed, cwd=work)
            assert report["status"] == "review"
            assert report["findings"] and report["errors"]
            assert "Broken.sol" in json.dumps(report["errors"])

        cell("findings outrank per-file errors", mixed_findings_and_error)

        def mutation_proof() -> None:
            source = CHECK.read_text(encoding="utf-8")
            old = "return decision.tainted and not decision.constrained"
            replacement = "return False  # mutation disables the destination decision"
            assert source.count(old) == 1
            mutant = work / "mutant-check.py"
            mutant.write_text(source.replace(old, replacement, 1), encoding="utf-8")
            fixture = FIXTURES / "positive_only_owner_parameter_target.sol"
            _, baseline = run_check(fixture, cwd=work)
            _, changed = run_check(fixture, cwd=work, script=mutant)
            assert finding_counts(baseline)[0] >= 1
            assert finding_counts(changed)[0] != finding_counts(baseline)[0]

        cell("destination-decision mutation proof", mutation_proof)

        def unavailable_compiler() -> None:
            empty_bin = work / "no-solc"
            empty_bin.mkdir()
            code, report = run_check(
                FIXTURES / "pair" / "negative.sol",
                cwd=work,
                environment={"OPENWATCH_SOLC": str(empty_bin)},
            )
            gated, _ = run_check(
                FIXTURES / "pair" / "negative.sol",
                "--enforce",
                cwd=work,
                environment={"OPENWATCH_SOLC": str(empty_bin)},
            )
            assert code == 0 and gated == 1
            assert report["status"] == "SOLC_UNAVAILABLE"
            assert "OPENWATCH_SOLC" in report["errors"][0]

        cell("unavailable compiler error verdict", unavailable_compiler)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
