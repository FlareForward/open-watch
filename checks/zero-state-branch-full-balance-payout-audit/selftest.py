#!/usr/bin/env python3
"""Exercise the zero-state full-balance payout check."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "fixtures"


def load_check_module():
    spec = importlib.util.spec_from_file_location("zero_state_payout_check", CHECK)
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
) -> tuple[int, dict[str, object], str]:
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
    return completed.returncode, json.loads(completed.stdout), completed.stderr


def cell(label: str, test: Callable[[], None]) -> None:
    try:
        test()
    except Exception:
        print(f"FAIL {label}")
        raise
    print(f"PASS {label}")


def skip(label: str, reason: str) -> None:
    print(f"SKIPPED ({reason}) {label}")


def count(report: dict[str, object]) -> int:
    return len(report.get("findings", []))


def unavailable_python(module: object) -> Path | None:
    candidates = [Path("/usr/bin/python3"), Path(sys.executable)]
    for candidate in candidates:
        if candidate.is_file() and not module._python_can_import_slither(candidate):
            return candidate
    return None


def assert_case(
    fixture: Path,
    expectation: str,
    work: Path,
    *,
    script: Path = CHECK,
) -> dict[str, object]:
    code, report, _ = run_check(fixture, cwd=work, script=script)
    assert code == 0
    assert report["schema"] == "openwatch.findings.v1"
    assert report["notice"] == "structural reader, not proof"
    assert not report["errors"]
    if expectation == "finding":
        assert report["status"] == "FINDINGS" and report["measured"] is True
        assert count(report) >= 1
        primary = [item for item in report["findings"] if item.get("tier") == "unbounded-payout"]
        assert primary and all(item.get("severity") == "HIGH" for item in primary)
        for finding in report["findings"]:
            for key in (
                "mechanism_function",
                "guard_variable",
                "guard",
                "transfer",
                "unweighted_argument",
                "reason",
            ):
                assert finding.get(key)
            assert finding["unweighted_argument"]["share_weighted"] is False
    else:
        assert expectation == "clean"
        assert report["status"] == "CLEAN" and report["measured"] is True
        assert count(report) == 0
    return report


def check_vendored_report(report: dict[str, object], stderr: str) -> None:
    assert report["status"] == "FINDINGS" and report["measured"] is True
    assert not report["errors"]
    assert report["summary"]["files"] == 1
    assert report["summary"]["unmeasured_files"] == 0
    assert {finding["file"] for finding in report["findings"]} == {"src/Bad.sol"}
    assert stderr.splitlines() == ["EXCLUDED dirs=lib,test files=2"]


def main() -> int:
    sys.dont_write_bytecode = True
    module = load_check_module()
    slither_available = module._slither_python() is not None
    solc_available = bool(module._find_solcs())
    reason = "no slither" if not slither_available else "no solc" if not solc_available else ""

    cases: list[tuple[str, Path, str]] = []
    for folder, expectation in (
        ("positive", "finding"),
        ("extra-positive", "finding"),
        ("negative", "clean"),
    ):
        cases.extend(
            (f"fixture {folder}/{path.name}", path, expectation)
            for path in sorted((FIXTURES / folder).glob("*.sol"))
        )

    dependent_labels = [
        *(label for label, _, _ in cases),
        "compile failure honesty",
        "findings outrank per-file errors",
        "mutation wrap full balance in share ratio",
        "mutation replace weighted amount with full balance",
        "directory exclusions",
        "explicit excluded folder target",
        "only excluded folder error",
        "exclusion mutation proof",
        "unavailable compiler error verdict",
    ]

    with tempfile.TemporaryDirectory(prefix="zero-state-payout-selftest-") as temporary:
        work = Path(temporary)

        def empty_and_missing() -> None:
            empty = work / "empty"
            empty.mkdir()
            for target in (empty, work / "missing"):
                code, report, _ = run_check(target, cwd=work)
                gated, _, _ = run_check(target, "--enforce", cwd=work)
                assert code == 0 and gated == 1 and report["status"] == "UNMEASURED"
                assert report["errors"] and report["measured"] is False

        cell("empty folder and missing target errors", empty_and_missing)

        no_slither = unavailable_python(module)
        if no_slither is None:
            skip("unavailable Slither document", "no interpreter without slither")
        else:
            def unavailable_slither() -> None:
                environment = {
                    "OPENWATCH_SLITHER_PYTHON": str(no_slither),
                    "PYTHONPATH": "",
                }
                fixture = FIXTURES / "negative" / "BalanceReadWithoutTransfer.sol"
                code, report, _ = run_check(fixture, cwd=work, environment=environment)
                gated, _, _ = run_check(
                    fixture, "--enforce", cwd=work, environment=environment
                )
                assert code == 0 and gated == 1
                assert report["status"] == "SLITHER_UNAVAILABLE"
                message = report["errors"][0]["message"]
                assert "OPENWATCH_SLITHER_PYTHON" in message
                assert "slither-analyzer" in message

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

        source = CHECK.read_text(encoding="utf-8")
        assert not re.search(r"allowlist|skip", source, re.IGNORECASE)
        cell("grep proof has no fixture bypass", lambda: None)

        if reason:
            for label in dependent_labels:
                skip(label, reason)
            return 0

        for label, fixture, expectation in cases:
            cell(label, lambda fixture=fixture, expectation=expectation: assert_case(
                fixture, expectation, work
            ))

        def compile_failure() -> None:
            broken = work / "Broken.sol"
            broken.write_text("pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8")
            code, report, _ = run_check(broken, cwd=work)
            gated, _, _ = run_check(broken, "--enforce", cwd=work)
            assert code == 0 and gated == 1
            assert report["status"] == "UNMEASURED" and report["measured"] is False
            assert not report["findings"] and report["errors"]

        cell("compile failure honesty", compile_failure)

        def mixed_findings_and_error() -> None:
            mixed = work / "mixed"
            mixed.mkdir()
            (mixed / "Positive.sol").write_bytes(
                (FIXTURES / "positive" / "EmptySupplySweep.sol").read_bytes()
            )
            (mixed / "Broken.sol").write_text(
                "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
            )
            _, report, _ = run_check(mixed, cwd=work)
            assert report["status"] == "FINDINGS"
            assert report["findings"] and report["errors"]
            assert "Broken.sol" in json.dumps(report["errors"])

        cell("findings outrank per-file errors", mixed_findings_and_error)

        def wrap_full_balance() -> None:
            source_path = FIXTURES / "positive" / "EmptySupplySweep.sol"
            mutated = work / "EmptySupplySweepWeighted.sol"
            text = source_path.read_text(encoding="utf-8")
            needle = "uint256 allAssets = asset.balanceOf(address(this));"
            replacement = "uint256 allAssets = asset.balanceOf(address(this)) * shares / totalSupply;"
            assert text.count(needle) == 1
            mutated.write_text(text.replace(needle, replacement, 1), encoding="utf-8")
            assert_case(mutated, "clean", work)

        cell("mutation wrap full balance in share ratio", wrap_full_balance)

        def replace_weighted_amount() -> None:
            source_path = FIXTURES / "negative" / "ShareWeightedZeroState.sol"
            mutated = work / "ShareWeightedZeroStateFullBalance.sol"
            text = source_path.read_text(encoding="utf-8")
            needle = "asset.balanceOf(address(this)) * shareAmount / totalShares"
            replacement = "asset.balanceOf(address(this))"
            assert text.count(needle) == 1
            mutated.write_text(text.replace(needle, replacement, 1), encoding="utf-8")
            assert_case(mutated, "finding", work)

        cell("mutation replace weighted amount with full balance", replace_weighted_amount)

        fixture = FIXTURES / "positive" / "EmptySupplySweep.sol"
        tree = work / "vendored-tree"
        for folder in (tree / "src", tree / "lib" / "vendored", tree / "test"):
            folder.mkdir(parents=True, exist_ok=True)
            shutil.copy2(fixture, folder / "Bad.sol")

        def directory_exclusions() -> None:
            code, report, stderr = run_check(tree, cwd=work)
            assert code == 0
            check_vendored_report(report, stderr)

        cell("directory exclusions", directory_exclusions)

        def explicit_excluded_folder() -> None:
            code, report, stderr = run_check(tree / "lib" / "vendored", cwd=work)
            assert code == 0 and report["status"] == "FINDINGS"
            assert report["summary"]["files"] == 1
            assert {item["file"] for item in report["findings"]} == {"Bad.sol"}
            assert stderr.splitlines() == ["EXCLUDED dirs=none files=0"]

        cell("explicit excluded folder target", explicit_excluded_folder)

        def only_excluded() -> None:
            root = work / "only-excluded"
            destination = root / "lib" / "vendored"
            destination.mkdir(parents=True)
            shutil.copy2(fixture, destination / "Bad.sol")
            code, report, stderr = run_check(root, cwd=work)
            gated, _, _ = run_check(root, "--enforce", cwd=work)
            assert code == 0 and gated == 1
            assert report["status"] == "UNMEASURED" and report["measured"] is False
            assert report["summary"] == {"files": 0, "findings": 0, "unmeasured_files": 1}
            assert stderr.splitlines() == ["EXCLUDED dirs=lib files=1"]

        cell("only excluded folder error", only_excluded)

        def exclusion_mutation() -> None:
            mutant = work / "mutant-check.py"
            text = CHECK.read_text(encoding="utf-8")
            pattern = re.compile(r"EXCLUDED_DIRS = frozenset\(\n    \{[^\n]+\}\n\)")
            changed, replacements = pattern.subn("EXCLUDED_DIRS = frozenset()", text, count=1)
            assert replacements == 1
            mutant.write_text(changed, encoding="utf-8")
            _, report, stderr = run_check(tree, cwd=work, script=mutant)
            try:
                check_vendored_report(report, stderr)
            except AssertionError:
                return
            raise AssertionError("removing exclusions did not break the directory-root proof")

        cell("exclusion mutation proof", exclusion_mutation)

        def unavailable_compiler() -> None:
            empty_bin = work / "no-solc"
            empty_bin.mkdir()
            target = FIXTURES / "negative" / "BalanceReadWithoutTransfer.sol"
            environment = {"OPENWATCH_SOLC": str(empty_bin)}
            code, report, _ = run_check(target, cwd=work, environment=environment)
            gated, _, _ = run_check(
                target, "--enforce", cwd=work, environment=environment
            )
            assert code == 0 and gated == 1
            assert report["status"] == "SOLC_UNAVAILABLE"
            assert "OPENWATCH_SOLC" in report["errors"][0]["message"]

        cell("unavailable compiler error verdict", unavailable_compiler)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
