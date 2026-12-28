#!/usr/bin/env python3
"""Exercise the ERC-4626 rate-as-oracle check against its public fixtures."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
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
    spec = importlib.util.spec_from_file_location("erc4626_rate_check", CHECK)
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


def finding_count(report: dict[str, object]) -> int:
    return len(
        [
            item
            for item in report.get("findings", [])
            if item.get("vuln_class") == "erc4626-rate-as-oracle"
            and item.get("severity") in {"HIGH", "CRITICAL"}
        ]
    )


def mutate_function_return(source_path: Path, destination: Path, qualified_name: str) -> None:
    source = source_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    target: ast.FunctionDef | ast.AsyncFunctionDef | None = None

    def visit(node: ast.AST, parents: tuple[str, ...] = ()) -> None:
        nonlocal target
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            name = ".".join((*parents, node.name))
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and name == qualified_name:
                target = node
                return
            for child in node.body:
                visit(child, (*parents, node.name))
            return
        for child in ast.iter_child_nodes(node):
            visit(child, parents)

    visit(tree)
    if target is None or not target.body:
        raise AssertionError(f"mutation site not found: {qualified_name}")
    insert_at = target.body[0].lineno - 1
    if (
        isinstance(target.body[0], ast.Expr)
        and isinstance(target.body[0].value, ast.Constant)
        and isinstance(target.body[0].value.value, str)
    ):
        insert_at = target.body[0].end_lineno or insert_at
    body_line = lines[target.body[0].lineno - 1]
    indent = body_line[: len(body_line) - len(body_line.lstrip())]
    mutated = "".join(
        lines[:insert_at] + [f"{indent}return None\n"] + lines[insert_at:]
    )
    compile(mutated, str(destination), "exec")
    destination.write_text(mutated, encoding="utf-8")


def main() -> int:
    sys.dont_write_bytecode = True
    module = load_check_module()
    slither_available = module._slither_python() is not None
    solc_available = bool(module._find_solcs())
    reason = "no slither" if not slither_available else "no solc" if not solc_available else ""

    fixtures = {
        "negative collapse identifier": FIXTURES / "negative_collapse_answer_price_per_share.sol",
        "negative neutral twin": FIXTURES / "negative_collapse_zeta_twin.sol",
        "negative guarded real flow": FIXTURES / "negative_guarded_real_flow.sol",
        "positive unguarded return sink": FIXTURES / "positive_unguarded_return_sink.sol",
        "positive handrolled state sink": FIXTURES / "positive_handrolled_state_sink.sol",
    }
    expected = {
        "negative collapse identifier": (0, None),
        "negative neutral twin": (0, None),
        "negative guarded real flow": (0, None),
        "positive unguarded return sink": (1, "HIGH"),
        "positive handrolled state sink": (1, "HIGH"),
    }

    with tempfile.TemporaryDirectory(prefix="erc4626-rate-selftest-") as temporary:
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
                    fixtures["negative collapse identifier"],
                    cwd=work,
                    environment={
                        "OPENWATCH_SLITHER_PYTHON": sys.executable,
                        "PYTHONPATH": "",
                    },
                )
                gated, _ = run_check(
                    fixtures["negative collapse identifier"],
                    "--enforce",
                    cwd=work,
                    environment={
                        "OPENWATCH_SLITHER_PYTHON": sys.executable,
                        "PYTHONPATH": "",
                    },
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
            *(f"compile {label}" for label in fixtures),
            *(f"fixture {label}" for label in fixtures),
            "neutral twin equality",
            "named mutation proof",
            "schema contract",
            "findings outrank per-file errors",
            "no network-capable imports",
        ]
        if reason:
            for label in dependent_labels:
                skip(label, reason)
            return 0

        for label, fixture in fixtures.items():
            def compile_fixture(fixture: Path = fixture) -> None:
                code, report = run_check(fixture, cwd=work)
                assert code == 0 and report["status"] in {"pass", "review-needed"}
                assert not report["errors"]

            cell(f"compile {label}", compile_fixture)

        reports: dict[str, dict[str, object]] = {}
        for label, fixture in fixtures.items():
            def assert_fixture(label: str = label, fixture: Path = fixture) -> None:
                code, report = run_check(fixture, cwd=work)
                count, severity = expected[label]
                assert code == 0 and finding_count(report) == count
                if severity:
                    assert {item["severity"] for item in report["findings"]} == {severity}
                reports[label] = report

            cell(f"fixture {label}", assert_fixture)

        cell(
            "neutral twin equality",
            lambda: (
                reports["negative collapse identifier"]["findings"]
                == reports["negative neutral twin"]["findings"]
            )
            or (_ for _ in ()).throw(AssertionError("twin findings differ")),
        )

        def mutation_proof() -> None:
            mutant = work / "mutant-check.py"
            mutate_function_return(CHECK, mutant, "FunctionAnalyzer._record_sink_if_any")
            fixture = fixtures["positive unguarded return sink"]
            _, baseline = run_check(fixture, cwd=work)
            _, changed = run_check(fixture, cwd=work, script=mutant)
            assert finding_count(baseline) == 1
            assert finding_count(changed) != finding_count(baseline)

        cell("named mutation proof", mutation_proof)

        def schema_contract() -> None:
            _, report = run_check(fixtures["positive unguarded return sink"], cwd=work)
            assert report["schema"] == "openwatch.findings.v1"
            assert {"detector", "status", "findings", "errors", "summary"} <= set(report)

        cell("schema contract", schema_contract)

        def mixed_findings_and_error() -> None:
            mixed = work / "mixed"
            mixed.mkdir()
            (mixed / "Positive.sol").write_bytes(
                fixtures["positive unguarded return sink"].read_bytes()
            )
            (mixed / "Broken.sol").write_text(
                "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
            )
            _, report = run_check(mixed, cwd=work)
            assert report["status"] == "review-needed"
            assert finding_count(report) >= 1 and report["errors"]
            assert "Broken.sol" in json.dumps(report["errors"])

        cell("findings outrank per-file errors", mixed_findings_and_error)

        def no_network_imports() -> None:
            tree = ast.parse(CHECK.read_text(encoding="utf-8"))
            imports = {
                alias.name.split(".", 1)[0]
                for node in ast.walk(tree)
                if isinstance(node, ast.Import)
                for alias in node.names
            }
            imports.update(
                (node.module or "").split(".", 1)[0]
                for node in ast.walk(tree)
                if isinstance(node, ast.ImportFrom)
            )
            assert not imports & {"http", "requests", "socket", "urllib"}

        cell("no network-capable imports", no_network_imports)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
