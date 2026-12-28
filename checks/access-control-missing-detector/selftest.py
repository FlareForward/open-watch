#!/usr/bin/env python3
"""Exercise the missing access-control check against its public fixtures."""

from __future__ import annotations

import ast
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
PAIR = FIXTURES / "pair"


def load_check_module():
    spec = importlib.util.spec_from_file_location("access_control_check", CHECK)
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


def count(report: dict[str, object]) -> int:
    return len(report.get("findings", []))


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

    def delegated_authorization_values() -> None:
        StateVariable = type("StateVariable", (), {})
        LocalVariable = type("LocalVariable", (), {})
        TemporaryVariable = type("TemporaryVariable", (), {})
        HighLevelCall = type("HighLevelCall", (), {})

        stored_manager = StateVariable()
        stored_manager.type = "address"
        caller_manager = LocalVariable()
        caller_manager.type = "address"
        result = TemporaryVariable()
        result.type = "bool"

        trusted_call = HighLevelCall()
        trusted_call.destination = stored_manager
        trusted_call.arguments = ["msg.sender"]
        trusted_call.lvalue = result
        allowed = module._delegated_authorization_value(trusted_call, {})
        assert allowed is not None and allowed.positive and not allowed.negative

        caller_call = HighLevelCall()
        caller_call.destination = caller_manager
        caller_call.arguments = ["msg.sender"]
        caller_call.lvalue = result
        assert module._delegated_authorization_value(caller_call, {}) is None

        deny_list_result = module._negate_auth(allowed)
        assert deny_list_result.negative and not deny_list_result.positive

    cell("delegated authorization value and polarity", delegated_authorization_values)

    slither_available = module._slither_python() is not None
    solc_available = bool(module._find_solcs())
    reason = "no slither" if not slither_available else "no solc" if not solc_available else ""

    cases = {
        "negative access control": (FIXTURES / "negative_access_control.sol", 0),
        "negative all guarded": (FIXTURES / "negative_all_guarded.sol", 0),
        "negative extra access control": (FIXTURES / "negative_extra_access_control.sol", 0),
        "negative inline require": (FIXTURES / "negative_inline_require.sol", 0),
        "negative permissionless caller usage": (FIXTURES / "negative_permissionless_caller_usage.sol", 0),
        "negative permissionless faucet": (FIXTURES / "negative_permissionless_faucet.sol", 0),
        "negative permissionless per asset owner": (FIXTURES / "negative_permissionless_per_asset_owner.sol", 0),
        "negative authorized mapping modifier": (
            FIXTURES / "negative_authorized_mapping_modifier.sol",
            0,
        ),
        "negative inline boolean guard": (FIXTURES / "negative_inline_boolean_guard.sol", 0),
        "negative delegated authorization manager": (
            FIXTURES / "negative_delegated_authorization_manager.sol",
            0,
        ),
        "negative owner record from stored contract": (
            FIXTURES / "negative_owner_record_from_stored_contract.sol",
            0,
        ),
        "positive external call is not a guard": (
            FIXTURES / "positive_external_call_is_not_a_guard.sol",
            2,
        ),
        "guard control flow": (FIXTURES / "guard_control_flow.sol", 11),
        "positive governance unprotected": (FIXTURES / "positive_governance_unprotected.sol", 1),
        "positive extra unguarded fee router": (FIXTURES / "positive_extra_unguarded_fee_router.sol", 2),
        "positive empty only authorized": (FIXTURES / "positive_empty_only_authorized.sol", 1),
        "positive sender event modifier": (FIXTURES / "positive_sender_event_modifier.sol", 1),
        "positive initializer": (FIXTURES / "positive_initializer.sol", 1),
        "positive delegated authorization argument": (
            FIXTURES / "positive_delegated_authorization_argument.sol",
            1,
        ),
        "positive delegated authorization deny list": (
            FIXTURES / "positive_delegated_authorization_denylist.sol",
            1,
        ),
        "positive owner unprotected": (FIXTURES / "positive_owner_unprotected.sol", 1),
        "positive unguarded oracle feed": (FIXTURES / "positive_unguarded_oracle_feed.sol", 1),
    }

    with tempfile.TemporaryDirectory(prefix="access-control-selftest-") as temporary:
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
                    FIXTURES / "negative_access_control.sol",
                    cwd=work,
                    environment={"OPENWATCH_SLITHER_PYTHON": sys.executable, "PYTHONPATH": ""},
                )
                gated, _ = run_check(
                    FIXTURES / "negative_access_control.sol",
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
            "owner convention signal",
            "extra no-convention signal",
            "oracle no-convention signal",
            "paired positive",
            "paired negative",
            "fixture mutation proof",
            "detector mutation proof",
            "paired negative sweep",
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
                label: str = label, fixture: Path = fixture, expected: int = expected
            ) -> None:
                code, report = run_check(fixture, cwd=work)
                assert code == 0 and not report["errors"] and count(report) == expected
                reports[label] = report

            cell(f"fixture {label}", assert_case)

        def initializer_wording() -> None:
            finding = reports["positive initializer"]["findings"][0]
            assert finding["why-unprotected"] == (
                "This initializer can be called once by whoever calls first, so the deployment "
                "must initialize it in the same transaction."
            )

        cell("initializer explains the first caller risk", initializer_wording)

        def guard_control_flow() -> None:
            findings = reports["guard control flow"]["findings"]
            names = {
                str(finding["function"]).split("(", 1)[0]
                for finding in findings
                if finding.get("contract") == "Probe"
            }
            assert names == {
                "openAfterWrite",
                "openBalance",
                "openBranch",
                "openDenyList",
                "openDenyListIf",
                "openHelper",
                "openInverted",
                "openNoRevert",
                "openOrEscape",
                "openPlain",
                "openSelfSupplied",
            }
            assert not any(name.startswith("shut") for name in names)

        cell("IR guard control flow and polarity", guard_control_flow)

        signal_cases = [
            ("owner convention signal", "positive owner unprotected", "a"),
            ("extra no-convention signal", "positive extra unguarded fee router", "c"),
            ("oracle no-convention signal", "positive unguarded oracle feed", "c"),
        ]
        for cell_label, report_label, wanted in signal_cases:
            def signal_cell(report_label: str = report_label, wanted: str = wanted) -> None:
                signals = [
                    signal["id"]
                    for finding in reports[report_label]["findings"]
                    for signal in finding["convention-signal"]
                ]
                assert wanted in signals

            cell(cell_label, signal_cell)

        def paired_positive() -> None:
            _, report = run_check(PAIR / "positive.sol", cwd=work)
            assert count(report) >= 1

        def paired_negative() -> None:
            _, report = run_check(PAIR / "negative.sol", cwd=work)
            assert count(report) == 0

        cell("paired positive", paired_positive)
        cell("paired negative", paired_negative)

        def fixture_mutation() -> None:
            source = (FIXTURES / "positive_owner_unprotected.sol").read_text(encoding="utf-8")
            mutated = source.replace("address public owner;", "address public custodian;")
            mutated = mutated.replace("owner = msg.sender;", "custodian = msg.sender;")
            mutated = mutated.replace("modifier onlyOwner()", "modifier openGate()")
            mutated = mutated.replace('require(msg.sender == owner, "not owner");', "")
            mutated = mutated.replace("external onlyOwner", "external openGate")
            mutated = mutated.replace("owner = newOwner;", "custodian = newOwner;")
            path = work / "positive_owner_neutralized.sol"
            path.write_text(mutated, encoding="utf-8")
            _, baseline = run_check(FIXTURES / "positive_owner_unprotected.sol", cwd=work)
            _, changed = run_check(path, cwd=work)
            assert count(baseline) != count(changed)

        cell("fixture mutation proof", fixture_mutation)

        def detector_mutation() -> None:
            mutant = work / "mutant-check.py"
            mutate_function_return(CHECK, mutant, "_protection_reason")
            fixture = FIXTURES / "positive_owner_unprotected.sol"
            _, baseline = run_check(fixture, cwd=work)
            _, changed = run_check(fixture, cwd=work, script=mutant)
            assert count(baseline) != count(changed)

        cell("detector mutation proof", detector_mutation)

        cell("paired negative sweep", paired_negative)

        def schema_contract() -> None:
            report = reports["positive owner unprotected"]
            assert report["schema"] == "openwatch.findings.v1"
            assert {"detector", "status", "findings", "errors", "summary"} <= set(report)

        cell("schema contract", schema_contract)

        def mixed_findings_and_error() -> None:
            mixed = work / "mixed"
            mixed.mkdir()
            (mixed / "Positive.sol").write_bytes(
                (FIXTURES / "positive_owner_unprotected.sol").read_bytes()
            )
            (mixed / "Broken.sol").write_text(
                "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
            )
            _, report = run_check(mixed, cwd=work)
            assert report["status"] == "review"
            assert count(report) >= 1 and report["errors"]
            assert "Broken.sol" in json.dumps(report["errors"])

        cell("findings outrank per-file errors", mixed_findings_and_error)

        def unavailable_compiler() -> None:
            empty_bin = work / "no-solc"
            empty_bin.mkdir()
            code, report = run_check(
                FIXTURES / "negative_access_control.sol",
                cwd=work,
                environment={"OPENWATCH_SOLC": str(empty_bin)},
            )
            gated, _ = run_check(
                FIXTURES / "negative_access_control.sol",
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
