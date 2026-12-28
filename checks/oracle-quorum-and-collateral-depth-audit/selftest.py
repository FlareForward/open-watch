#!/usr/bin/env python3
"""Exercise the oracle quorum and collateral-depth check."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
README = ROOT / "README.md"
FIXTURES = ROOT / "fixtures"


def load_check_module():
    spec = importlib.util.spec_from_file_location("oracle_depth_check", CHECK)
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


def rules(report: dict[str, object]) -> list[tuple[str, str]]:
    return sorted(
        (str(item["rule_id"]), str(item["severity"]))
        for item in report.get("findings", [])
    )


def mutate_fixture(source: Path, destination: Path, old_text: str) -> None:
    text = source.read_text(encoding="utf-8")
    if old_text not in text:
        raise AssertionError(f"mutation text not found in {source}")
    destination.write_text(text.replace(old_text, "", 1), encoding="utf-8")


def mutate_function_return(
    source_path: Path, destination: Path, function_name: str, value: str
) -> None:
    source = source_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    target = next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == function_name
        ),
        None,
    )
    if target is None or not target.body:
        raise AssertionError(f"mutation target not found: {function_name}")
    lines = source.splitlines(keepends=True)
    insert_at = target.body[0].lineno - 1
    if (
        isinstance(target.body[0], ast.Expr)
        and isinstance(target.body[0].value, ast.Constant)
        and isinstance(target.body[0].value.value, str)
    ):
        insert_at = target.body[0].end_lineno or insert_at
    body_line = lines[target.body[0].lineno - 1]
    indent = body_line[: len(body_line) - len(body_line.lstrip())]
    mutated = "".join(lines[:insert_at] + [f"{indent}return {value}\n"] + lines[insert_at:])
    compile(mutated, str(destination), "exec")
    destination.write_text(mutated, encoding="utf-8")


def main() -> int:
    sys.dont_write_bytecode = True
    module = load_check_module()
    slither_available = module._slither_python() is not None
    solc_available = bool(module._find_solcs())
    reason = "no slither" if not slither_available else "no solc" if not solc_available else ""

    cases = {
        "seed aggmean": (FIXTURES / "AggMean.sol", [("OQD-001", "HIGH"), ("OQD-003", "MEDIUM")]),
        "positive oqd002": (FIXTURES / "positive-oqd002.sol", [("OQD-002", "HIGH")]),
        "positive oqd003": (FIXTURES / "positive-oqd003.sol", [("OQD-003", "MEDIUM")]),
        "negative oqd001": (FIXTURES / "negative-oqd001.sol", []),
        "negative oqd002 previous": (FIXTURES / "negative-oqd002-previous.sol", []),
        "negative oqd002 delay": (FIXTURES / "negative-oqd002-delay.sol", []),
        "negative oqd003": (FIXTURES / "negative-oqd003.sol", []),
        "evasion oqd001": (FIXTURES / "evasion-oqd001.sol", [("OQD-001", "HIGH"), ("OQD-001", "HIGH")]),
        "evasion oqd002": (FIXTURES / "evasion-oqd002.sol", [("OQD-002", "HIGH")]),
        "evasion oqd003": (FIXTURES / "evasion-oqd003.sol", [("OQD-003", "MEDIUM")]),
    }

    with tempfile.TemporaryDirectory(prefix="oracle-depth-selftest-") as temporary:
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
                    FIXTURES / "AggMean.sol",
                    cwd=work,
                    environment={"OPENWATCH_SLITHER_PYTHON": sys.executable, "PYTHONPATH": ""},
                )
                gated, _ = run_check(
                    FIXTURES / "AggMean.sol",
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
            *(f"fixture {label}" for label in cases),
            "fixture mutation oqd001",
            "fixture mutation oqd002",
            "fixture mutation oqd003",
            "detector mutation oqd001",
            "detector mutation oqd002",
            "detector mutation oqd003",
            "no suppression interface",
            "schema contract",
            "findings outrank per-file errors",
            "unavailable compiler error verdict",
        ]
        if reason:
            for label in dependent_labels:
                skip(label, reason)
            return 0

        reports: dict[str, dict[str, object]] = {}
        for label, (fixture, expected) in cases.items():
            def assert_case(
                label: str = label,
                fixture: Path = fixture,
                expected: list[tuple[str, str]] = expected,
            ) -> None:
                code, report = run_check(fixture, cwd=work)
                assert code == 0 and not report["errors"]
                assert rules(report) == sorted(expected)
                assert report["summary"]["functions_scanned"] > 0
                reports[label] = report

            cell(f"fixture {label}", assert_case)

        def assert_mutated(label: str, path: Path, expected: list[tuple[str, str]]) -> None:
            _, report = run_check(path, cwd=work)
            assert rules(report) == sorted(expected), label

        first = work / "mutated-oqd001-a.sol"
        second = work / "mutated-oqd001.sol"
        mutate_fixture(
            FIXTURES / "negative-oqd001.sol",
            first,
            '        require(members.length >= 3, "quorum");\n',
        )
        mutate_fixture(
            first,
            second,
            '        require(high - low <= low / 10, "spread");\n',
        )
        cell("fixture mutation oqd001", lambda: assert_mutated("oqd001", second, [("OQD-001", "HIGH")]))

        mutated_two = work / "mutated-oqd002.sol"
        mutate_fixture(
            FIXTURES / "negative-oqd002-previous.sol",
            mutated_two,
            '        require(current >= previous ? current - previous <= previous / 20 : previous - current <= previous / 20, "jump");\n',
        )
        cell("fixture mutation oqd002", lambda: assert_mutated("oqd002", mutated_two, [("OQD-002", "HIGH")]))

        mutated_three = work / "mutated-oqd003.sol"
        mutate_fixture(
            FIXTURES / "negative-oqd003.sol",
            mutated_three,
            "        if (raw > bound) return bound;\n",
        )
        cell("fixture mutation oqd003", lambda: assert_mutated("oqd003", mutated_three, [("OQD-003", "MEDIUM")]))

        detector_mutations = [
            ("oqd001", "_count_guard", "True", FIXTURES / "evasion-oqd001.sol", "OQD-001", 2, 0),
            ("oqd002", "_deviation_guard", "True", FIXTURES / "positive-oqd002.sol", "OQD-002", 1, 0),
            ("oqd003", "_depth_guard", "False", FIXTURES / "negative-oqd003.sol", "OQD-003", 0, 1),
        ]
        for label, function, value, fixture, rule, baseline_count, mutant_count in detector_mutations:
            def mutation_cell(
                label: str = label,
                function: str = function,
                value: str = value,
                fixture: Path = fixture,
                rule: str = rule,
                baseline_count: int = baseline_count,
                mutant_count: int = mutant_count,
            ) -> None:
                mutant = work / f"mutant-{label}.py"
                mutate_function_return(CHECK, mutant, function, value)
                _, baseline = run_check(fixture, cwd=work)
                _, changed = run_check(fixture, cwd=work, script=mutant)
                assert sum(item["rule_id"] == rule for item in baseline["findings"]) == baseline_count
                assert sum(item["rule_id"] == rule for item in changed["findings"]) == mutant_count

            cell(f"detector mutation {label}", mutation_cell)

        def no_suppression_interface() -> None:
            text = CHECK.read_text(encoding="utf-8") + README.read_text(encoding="utf-8")
            assert re.search(r"--(?:skip|ignore|suppress)|OQD_.*ALLOWLIST", text) is None

        cell("no suppression interface", no_suppression_interface)

        def schema_contract() -> None:
            report = reports["seed aggmean"]
            assert report["schema"] == "openwatch.findings.v1"
            assert {"detector", "status", "findings", "errors", "summary"} <= set(report)

        cell("schema contract", schema_contract)

        def mixed_findings_and_error() -> None:
            mixed = work / "mixed"
            mixed.mkdir()
            (mixed / "Positive.sol").write_bytes((FIXTURES / "AggMean.sol").read_bytes())
            (mixed / "Broken.sol").write_text(
                "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
            )
            _, report = run_check(mixed, cwd=work)
            assert report["status"] == "review"
            assert report["findings"] and report["errors"]
            assert "Broken.sol" in json.dumps(report["errors"])

        cell("findings outrank per-file errors", mixed_findings_and_error)

        def unavailable_compiler() -> None:
            empty_bin = work / "no-solc"
            empty_bin.mkdir()
            code, report = run_check(
                FIXTURES / "AggMean.sol",
                cwd=work,
                environment={"OPENWATCH_SOLC": str(empty_bin)},
            )
            gated, _ = run_check(
                FIXTURES / "AggMean.sol",
                "--enforce",
                cwd=work,
                environment={"OPENWATCH_SOLC": str(empty_bin)},
            )
            assert code == 0 and gated == 1
            assert report["status"] == "SOLC_UNAVAILABLE"
            assert "OPENWATCH_SOLC" in report["errors"][0]["message"]

        cell("unavailable compiler error verdict", unavailable_compiler)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
