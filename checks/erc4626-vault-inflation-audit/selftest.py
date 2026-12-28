#!/usr/bin/env python3
"""Exercise the ERC-4626 vault-inflation check."""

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
FIXTURES = ROOT / "fixtures"


def load_check_module():
    spec = importlib.util.spec_from_file_location("erc4626_inflation_check", CHECK)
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


def findings(report: dict[str, object]) -> list[dict[str, object]]:
    return [
        item
        for item in report.get("findings", [])
        if item.get("vuln_class") == "erc4626-inflation-donation"
    ]


def unavailable_python(module: object) -> Path | None:
    candidates = [Path("/usr/bin/python3"), Path(sys.executable)]
    for candidate in candidates:
        if candidate.is_file() and not module._python_can_import_slither(candidate):
            return candidate
    return None


def assert_count(
    fixture: Path,
    expected: int,
    work: Path,
    *,
    severity: str | None = None,
    status: str | None = None,
    script: Path = CHECK,
) -> dict[str, object]:
    code, report = run_check(fixture, cwd=work, script=script)
    assert code == 0 and not report["errors"]
    assert report["schema"] == "openwatch.findings.v1"
    if status:
        assert report["status"] == status
    matched = findings(report)
    assert len(matched) == expected
    if severity:
        assert {item["severity"] for item in matched} == {severity}
    return report


def mutate_function_return(source_path: Path, destination: Path, function_name: str) -> None:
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
    mutated = "".join(lines[:insert_at] + [f"{indent}return None\n"] + lines[insert_at:])
    compile(mutated, str(destination), "exec")
    destination.write_text(mutated, encoding="utf-8")


def main() -> int:
    sys.dont_write_bytecode = True
    module = load_check_module()
    slither_available = module._slither_python() is not None
    solc_available = bool(module._find_solcs())
    reason = "no slither" if not slither_available else "no solc" if not solc_available else ""

    a_probe = FIXTURES / "negative_mechanism_a_concat_identifier.sol"
    a_twin = FIXTURES / "negative_mechanism_a_neutral_twin.sol"
    b_probe = FIXTURES / "negative_mechanism_b_convert_clone_identifier.sol"
    b_twin = FIXTURES / "negative_mechanism_b_neutral_twin.sol"
    negative_virtual = FIXTURES / "negative_virtual_offset_vault.sol"
    negative_handrolled = FIXTURES / "negative_handrolled_virtual_offset_vault.sol"
    negative_extra = FIXTURES / "negative_extra_donation_vault.sol"
    negative_deadshare = FIXTURES / "negative_deadshare_state_assignment_vault.sol"
    positive_erc4626 = FIXTURES / "positive_unmitigated_erc4626_shape.sol"
    positive_general = FIXTURES / "positive_unmitigated_generalized_shape.sol"
    positive_extra = FIXTURES / "positive_extra_donation_vault.sol"
    positive_deadshare = FIXTURES / "positive_deadshare_lookalike_vault.sol"

    compile_cases = [
        ("compile mechanism-A concat identifier negative", a_probe),
        ("compile mechanism-A neutral twin negative", a_twin),
        ("compile mechanism-B convert clone negative", b_probe),
        ("compile mechanism-B neutral twin negative", b_twin),
        ("compile virtual-offset mitigated vault negative", negative_virtual),
        ("compile hand-rolled virtual-offset mitigated vault negative", negative_handrolled),
        ("compile extra donation vault mitigated negative", negative_extra),
        ("compile dead-share state-assignment mitigated vault negative", negative_deadshare),
        ("compile unmitigated ERC-4626 shape positive", positive_erc4626),
        ("compile unmitigated generalized shape positive", positive_general),
        ("compile extra donation vault positive", positive_extra),
        ("compile dead-share lookalike vault positive", positive_deadshare),
    ]
    detector_cases = [
        ("negative mechanism A concat identifier", a_probe, 0, None, "pass"),
        ("negative mechanism A neutral twin", a_twin, 0, None, "pass"),
        ("negative mechanism B convert clone identifier", b_probe, 0, None, "pass"),
        ("negative mechanism B neutral twin", b_twin, 0, None, "pass"),
        ("negative virtual offset vault", negative_virtual, 0, None, "pass"),
        ("negative handrolled virtual offset vault", negative_handrolled, 0, None, "pass"),
        ("negative extra donation vault", negative_extra, 0, None, "pass"),
        ("negative deadshare state assignment vault", negative_deadshare, 0, None, "pass"),
        ("positive unmitigated ERC-4626 shape", positive_erc4626, 1, None, "review-needed"),
        ("positive unmitigated generalized shape", positive_general, 1, None, "review-needed"),
        ("positive extra donation vault", positive_extra, 1, "HIGH", "review-needed"),
        ("positive deadshare lookalike vault", positive_deadshare, 1, "HIGH", "review-needed"),
    ]
    dependent_labels = [
        *(label for label, _ in compile_cases),
        *(label for label, *_ in detector_cases),
        "mechanism A twin equality",
        "mechanism B twin equality",
        "compile failure honesty",
        "findings outrank per-file errors",
        "share-sink mutation proof",
        "unavailable compiler error verdict",
    ]

    with tempfile.TemporaryDirectory(prefix="erc4626-inflation-selftest-") as temporary:
        work = Path(temporary)

        def non_vacuity() -> None:
            assert CHECK.is_file()

        cell("non-vacuity control", non_vacuity)

        def empty_and_missing() -> None:
            empty = work / "empty"
            empty.mkdir()
            for target in (empty, work / "missing"):
                code, report = run_check(target, cwd=work)
                gated, _ = run_check(target, "--enforce", cwd=work)
                assert code == 0 and gated == 1 and report["status"] == "error"
                assert report["errors"]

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
                code, report = run_check(a_probe, cwd=work, environment=environment)
                gated, _ = run_check(
                    a_probe, "--enforce", cwd=work, environment=environment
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

        def no_network_tokens() -> None:
            source = CHECK.read_text(encoding="utf-8")
            fragments = [
                "url" + "lib",
                "requ" + "ests",
                "sock" + "et",
                "cu" + "rl",
                "wg" + "et",
                "git clone",
                "pip install",
                "npm install",
            ]
            assert not any(fragment in source for fragment in fragments)

        cell("no-network grep", no_network_tokens)

        if reason:
            for label in dependent_labels:
                skip(label, reason)
            return 0

        def compile_fixture(fixture: Path) -> None:
            code, report = run_check(fixture, cwd=work)
            assert code == 0 and not report["errors"]
            assert report["summary"]["files_scanned"] == 1

        for label, fixture in compile_cases:
            cell(label, lambda fixture=fixture: compile_fixture(fixture))

        reports: dict[str, dict[str, object]] = {}
        for label, fixture, expected, severity, status in detector_cases:
            def detector_cell(
                label: str = label,
                fixture: Path = fixture,
                expected: int = expected,
                severity: str | None = severity,
                status: str = status,
            ) -> None:
                reports[label] = assert_count(
                    fixture,
                    expected,
                    work,
                    severity=severity,
                    status=status,
                )

            cell(label, detector_cell)

        cell(
            "mechanism A twin equality",
            lambda: (
                findings(reports["negative mechanism A concat identifier"])
                == findings(reports["negative mechanism A neutral twin"])
            ) or (_ for _ in ()).throw(AssertionError("mechanism A twins differ")),
        )
        cell(
            "mechanism B twin equality",
            lambda: (
                findings(reports["negative mechanism B convert clone identifier"])
                == findings(reports["negative mechanism B neutral twin"])
            ) or (_ for _ in ()).throw(AssertionError("mechanism B twins differ")),
        )

        def compile_failure() -> None:
            broken = work / "Broken.sol"
            broken.write_text("pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8")
            code, report = run_check(broken, cwd=work)
            gated, _ = run_check(broken, "--enforce", cwd=work)
            assert code == 0 and gated == 1
            assert report["status"] == "error" and report["errors"]
            assert not report["findings"]

        cell("compile failure honesty", compile_failure)

        def mixed_findings_and_error() -> None:
            mixed = work / "mixed"
            mixed.mkdir()
            (mixed / "Positive.sol").write_bytes(positive_extra.read_bytes())
            (mixed / "Broken.sol").write_text(
                "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
            )
            _, report = run_check(mixed, cwd=work)
            assert report["status"] == "review-needed"
            assert findings(report) and report["errors"]
            assert "Broken.sol" in json.dumps(report["errors"])

        cell("findings outrank per-file errors", mixed_findings_and_error)

        def mutation_proof() -> None:
            mutant = work / "mutant-check.py"
            mutate_function_return(CHECK, mutant, "_record_share_sink")
            baseline = assert_count(positive_extra, 1, work)
            changed = assert_count(positive_extra, 0, work, script=mutant)
            assert len(findings(baseline)) != len(findings(changed))

        cell("share-sink mutation proof", mutation_proof)

        def unavailable_compiler() -> None:
            empty_bin = work / "no-solc"
            empty_bin.mkdir()
            environment = {"OPENWATCH_SOLC": str(empty_bin)}
            code, report = run_check(a_probe, cwd=work, environment=environment)
            gated, _ = run_check(
                a_probe, "--enforce", cwd=work, environment=environment
            )
            assert code == 0 and gated == 1
            assert report["status"] == "SOLC_UNAVAILABLE"
            assert "OPENWATCH_SOLC" in report["errors"][0]

        cell("unavailable compiler error verdict", unavailable_compiler)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
