#!/usr/bin/env python3
"""Exercise partial-decode findings, errors, enforcement, and compiler discovery."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


CHECK_ROOT = Path(__file__).resolve().parent
CHECK = CHECK_ROOT / "check.py"
FIXTURES = CHECK_ROOT / "fixtures"


def load_check_module():
    spec = importlib.util.spec_from_file_location("partial_decode_check", CHECK)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load check.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def run_check(
    target: Path | None,
    *flags: str,
    cwd: Path,
    environment: dict[str, str] | None = None,
    script: Path = CHECK,
) -> tuple[int, dict[str, object], str]:
    command = [sys.executable, "-B", str(script)]
    if target is not None:
        command.append(str(target))
    command.extend(flags)
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if environment:
        env.update(environment)
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    report = {} if "--human" in flags else json.loads(completed.stdout)
    return completed.returncode, report, completed.stdout


def cell(label: str, test: Callable[[], None]) -> None:
    try:
        test()
    except Exception:
        print(f"FAIL {label}")
        raise
    print(f"PASS {label}")


def skip(label: str) -> None:
    print(f"SKIPPED (no solc) {label}")


def acceptable_file_state(item: dict[str, object]) -> bool:
    if item["status"] == "OK":
        return True
    error = item.get("error")
    return (
        item["status"] == "ERROR"
        and isinstance(error, dict)
        and error.get("name") == "COMPILATION_ERROR_RECOVERED_AST"
    )


def main() -> int:
    sys.dont_write_bytecode = True
    module = load_check_module()
    compiler_found = bool(module.discover_compilers())

    with tempfile.TemporaryDirectory(prefix="pdlo-selftest-") as temporary:
        work = Path(temporary)

        def source_compiles() -> None:
            compile(CHECK.read_text(encoding="utf-8"), str(CHECK), "exec")

        cell("source compiles", source_compiles)

        if compiler_found:
            def positive_set() -> None:
                code, report, _ = run_check(FIXTURES / "tp", cwd=work)
                files = report["files"]
                assert code == 0 and isinstance(files, list) and len(files) == 8
                assert report["summary"]["high"] == 8
                assert all(
                    item["findings"] == 1 and acceptable_file_state(item)
                    for item in files
                )

            def negative_set() -> None:
                code, report, _ = run_check(FIXTURES / "tn", cwd=work)
                files = report["files"]
                assert code == 0 and isinstance(files, list) and len(files) == 9
                assert report["summary"]["high"] == 0
                assert all(
                    item["findings"] == 0 and acceptable_file_state(item)
                    for item in files
                )

            def vulnerable_seed() -> None:
                code, report, _ = run_check(FIXTURES / "Vuln.sol", cwd=work)
                assert code == 0 and report["status"] == "HIGH"
                assert report["summary"]["high"] == 1

            def safe_seed() -> None:
                code, report, _ = run_check(FIXTURES / "Safe.sol", cwd=work)
                assert code == 0 and report["status"] == "CLEAN"
                assert report["summary"]["high"] == 0

            def human_mode() -> None:
                code, _, output = run_check(
                    FIXTURES / "Vuln.sol", "--human", cwd=work
                )
                assert code == 0 and "HIGH PDLO-" in output

            def enforcement() -> None:
                bad, _, _ = run_check(
                    FIXTURES / "Vuln.sol", "--enforce", cwd=work
                )
                good, _, _ = run_check(
                    FIXTURES / "Safe.sol", "--enforce", cwd=work
                )
                assert bad == 1 and good == 0

            def structural_mutation() -> None:
                mutant_root = work / "mutant-check"
                mutant_root.mkdir()
                mutant = mutant_root / "check.py"
                (work / "solc_project.py").write_bytes(
                    (CHECK_ROOT.parent / "solc_project.py").read_bytes()
                )
                source = CHECK.read_text(encoding="utf-8")
                old = "STRUCTURAL_RULE_ENABLED = True"
                assert source.count(old) == 1
                mutant.write_text(
                    source.replace(old, "STRUCTURAL_RULE_ENABLED = False"),
                    encoding="utf-8",
                )
                code, report, _ = run_check(
                    FIXTURES / "tp", cwd=work, script=mutant
                )
                assert code == 0 and report["summary"]["high"] == 0
                assert all(item["findings"] == 0 for item in report["files"])

            def remapped_import() -> None:
                project = FIXTURES / "remapping-project"
                code, report, _ = run_check(project / "src", cwd=work)
                assert code == 0 and report["status"] == "CLEAN"
                assert report["summary"]["files_ok"] == 1
                assert report["files"][0]["error"] is None

            cell("positive fixtures 8/8", positive_set)
            cell("negative fixtures 9/9", negative_set)
            cell("vulnerable seed", vulnerable_seed)
            cell("safe seed", safe_seed)
            cell("human output", human_mode)
            cell("enforcement exits", enforcement)
            cell("structural mutation misses 8/8", structural_mutation)
            cell("Foundry remapping import resolves", remapped_import)
        else:
            for label in (
                "positive fixtures 8/8",
                "negative fixtures 9/9",
                "vulnerable seed",
                "safe seed",
                "human output",
                "enforcement exits",
                "structural mutation misses 8/8",
                "Foundry remapping import resolves",
            ):
                skip(label)

        def input_errors() -> None:
            missing_code, missing, _ = run_check(work / "missing.sol", cwd=work)
            empty = work / "empty.sol"
            empty.write_text("", encoding="utf-8")
            empty_code, empty_report, _ = run_check(empty, cwd=work)
            noarg_code, noargs, _ = run_check(None, cwd=work)
            assert missing_code == empty_code == noarg_code == 0
            assert missing["status"] == "ERROR"
            assert missing["input_errors"][0]["name"] == "UNREADABLE_INPUT"
            assert empty_report["status"] == "ERROR"
            assert empty_report["files"][0]["error"]["name"] == "EMPTY_INPUT"
            assert noargs["status"] == "ERROR"
            assert noargs["input_errors"][0]["name"] == "EMPTY_INPUT"

        cell("named missing, empty, and no-argument errors", input_errors)

        def unavailable_compiler() -> None:
            empty_bin = work / "no-solc"
            empty_bin.mkdir()
            code, report, _ = run_check(
                FIXTURES / "Vuln.sol",
                cwd=work,
                environment={
                    "OPENWATCH_SOLC": str(empty_bin),
                    "PATH": str(empty_bin),
                },
            )
            assert code == 0 and report["status"] == "UNMEASURED"
            assert report["files"][0]["status"] == "UNMEASURED"
            error = report["files"][0]["error"]
            assert error["name"] == "SOLC_UNAVAILABLE"
            assert "OPENWATCH_SOLC" in error["message"]

        cell("unavailable compiler is unmeasured", unavailable_compiler)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
