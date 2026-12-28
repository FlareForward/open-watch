#!/usr/bin/env python3
"""Exercise the reversible-rate check against its public fixture manifest."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Callable


CHECK_ROOT = Path(__file__).resolve().parent
CHECK = CHECK_ROOT / "check.py"
README = CHECK_ROOT / "README.md"
FIXTURES = CHECK_ROOT / "fixtures"
MANIFEST = FIXTURES / "expected-results.json"


def load_check_module():
    spec = importlib.util.spec_from_file_location("reversible_rate_check", CHECK)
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
    script: Path = CHECK,
    environment: dict[str, str] | None = None,
) -> tuple[int, dict[str, object]]:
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
    if not completed.stdout.strip():
        raise AssertionError(
            f"check printed no JSON: exit={completed.returncode} stderr={completed.stderr!r}"
        )
    return completed.returncode, json.loads(completed.stdout)


def cell(label: str, test: Callable[[], None]) -> None:
    try:
        test()
    except Exception:
        print(f"FAIL {label}")
        raise
    print(f"PASS {label}")


def skip(label: str) -> None:
    print(f"SKIPPED (no solc) {label}")


def relative_finding_path(finding: dict[str, object]) -> str:
    return str(Path(str(finding["file"])).resolve().relative_to(FIXTURES.resolve()))


def expected_counts(manifest: dict[str, object]) -> dict[str, int]:
    return {
        str(case["path"]): int(case["expected_findings"])
        for case in manifest["cases"]
    }


def report_counts(report: dict[str, object]) -> Counter[str]:
    return Counter(
        relative_finding_path(finding)
        for finding in report.get("findings", [])
        if isinstance(finding, dict)
    )


def report_matches_manifest(
    report: dict[str, object], manifest: dict[str, object]
) -> bool:
    try:
        expected = expected_counts(manifest)
        counts = report_counts(report)
        if (
            report.get("schema") != "openwatch.findings.v1"
            or report.get("analysis_kind") != "solc-ast-structural-screen"
            or report.get("status") != "REVIEW_NEEDED"
            or report.get("errors")
            or not report.get("solc")
            or any(counts[path] != count for path, count in expected.items())
            or bool(set(counts) - set(expected))
        ):
            return False
        max_resolution = {
            str(case["path"]): case["expected_max_helper_resolved"]
            for case in manifest["cases"]
            if "expected_max_helper_resolved" in case
        }
        forms: set[str] = set()
        for finding in report.get("findings", []):
            relative = relative_finding_path(finding)
            required = {
                "type",
                "detector_id",
                "severity",
                "class",
                "file",
                "line",
                "function",
                "state_variable",
                "ratchet_form",
                "reason",
                "localized_step",
                "rollback_point",
                "evidence",
                "proposed_retry",
                "proposed_rollback",
                "proposed_fix_diff",
                "manual_approval_required",
                "max_helper_resolved",
                "confidence",
            }
            if not required <= set(finding):
                return False
            evidence = finding["evidence"]
            if (
                finding["type"] != "openwatch_finding"
                or finding["rule_id"] != "RRR-001"
                or finding["severity"] != "medium"
                or finding["class"] != "reversible-rate-ratchet"
                or not isinstance(finding["line"], int)
                or finding["line"] < 1
                or not finding["function"]
                or not finding["state_variable"]
                or finding["manual_approval_required"] is not True
                or finding["proposed_fix_diff"] is not None
            ):
                return False
            for key in (
                "file",
                "line",
                "function",
                "state_variable",
                "ratchet_form",
                "max_helper_resolved",
                "confidence",
            ):
                if evidence.get(key) != finding.get(key):
                    return False
            expected_confidence = (
                "medium" if finding["max_helper_resolved"] is False else "high"
            )
            if finding["confidence"] != expected_confidence:
                return False
            if (
                relative in max_resolution
                and finding["max_helper_resolved"] is not max_resolution[relative]
            ):
                return False
            forms.add(str(finding["ratchet_form"])[:3])
        return (
            forms == {"(a)", "(b)", "(c)", "(d)"}
            and "never an all-clear" in str(report.get("clean_result_meaning", ""))
        )
    except (AssertionError, KeyError, TypeError, ValueError):
        return False


def mutate_tag(source: str, tag: str) -> str:
    lines = source.splitlines(keepends=True)
    tag_lines = [
        index
        for index, line in enumerate(lines, 1)
        if f"# MUT: {tag}" in line
    ]
    if len(tag_lines) != 1:
        raise AssertionError(f"mutation tag {tag!r} has {len(tag_lines)} landing sites")
    tree = ast.parse(source)
    candidates = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and node.lineno <= tag_lines[0] <= node.end_lineno
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, bool)
    ]
    if len(candidates) != 1:
        raise AssertionError(f"mutation tag {tag!r} is not on one boolean assignment")
    value = candidates[0].value
    offsets: list[int] = []
    position = 0
    for line in lines:
        offsets.append(position)
        position += len(line)
    start = offsets[value.lineno - 1] + value.col_offset
    end = offsets[value.end_lineno - 1] + value.end_col_offset
    replacement = "False" if value.value is True else "True"
    mutated = source[:start] + replacement + source[end:]
    compile(mutated, "mutant-check.py", "exec")
    return mutated


def main() -> int:
    sys.dont_write_bytecode = True
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    module = load_check_module()
    compiler_found = bool(module._find_solcs())

    with tempfile.TemporaryDirectory(prefix="rrr-selftest-") as temporary:
        work = Path(temporary)

        def source_contract() -> None:
            source = CHECK.read_text(encoding="utf-8")
            readme = README.read_text(encoding="utf-8")
            tree = ast.parse(source)
            imports: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name.split(".", 1)[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.add((node.module or "").split(".", 1)[0])
            assert "re" not in imports
            allowed = {
                "__future__",
                "argparse",
                "json",
                "os",
                "shutil",
                "subprocess",
                "sys",
                "tempfile",
                "dataclasses",
                "pathlib",
                "typing",
                "solc_project",
                "wording",
            }
            assert not imports - allowed

            write_calls = {
                "chmod",
                "mkdir",
                "open",
                "rename",
                "replace",
                "rmdir",
                "touch",
                "unlink",
                "write",
                "write_bytes",
                "write_text",
                "writelines",
                "rmtree",
            }
            arguments: list[str] = []
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                name = (
                    node.func.id
                    if isinstance(node.func, ast.Name)
                    else getattr(node.func, "attr", "")
                )
                if name in write_calls:
                    receiver = (
                        node.func.value
                        if isinstance(node.func, ast.Attribute)
                        else None
                    )
                    temporary_write = (
                        name == "write_text"
                        and isinstance(receiver, ast.Name)
                        and receiver.id == "temporary_file"
                    )
                    temporary_cleanup = (
                        name == "rmtree"
                        and isinstance(receiver, ast.Name)
                        and receiver.id == "shutil"
                    )
                    assert temporary_write or temporary_cleanup
                if (
                    name == "add_argument"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                ):
                    arguments.append(str(node.args[0].value))
            assert arguments == ["target", "--enforce"]

            constants = {
                node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)
            }
            for required in (
                "--stop-after",
                "parsing",
                "--ast-compact-json",
                "SOLC_UNAVAILABLE",
                "PARSE_FAILED",
            ):
                assert required in constants

            tags = [
                line.split("# MUT: ", 1)[1].strip()
                for line in source.splitlines()
                if "# MUT: " in line
            ]
            assert len(tags) >= 47 and len(tags) == len(set(tags))
            fixture_names = [Path(case["path"]).name for case in manifest["cases"]]
            assert not [name for name in fixture_names if name in source]
            for forbidden in (
                "allowlist",
                "suppression",
                "suppress_finding",
                "skip_file",
                "ignore_file",
            ):
                assert forbidden not in source.lower()

            assert "never an all-clear" in readme.lower()
            assert "not the real Pare source" in readme
            for phrase in (
                "SourceUnit-level free function",
                "callee parameters",
                "`require`, `assert`, `revert`",
                "imported free-function payout",
                "Unary `++` writes are increment-only; unary `--` writes are decreasing",
                "`delete` resets are decreasing writers",
                "parent record",
                "false alarms as well as misses",
                "library storage-parameter writes remain invisible",
            ):
                assert phrase in readme
            assert "seeded_fixture_sha256" not in manifest

        cell("source contract and documentation", source_contract)

        if compiler_found:
            def manifest_check() -> None:
                cases = manifest["cases"]
                inventory = {
                    str(path.resolve().relative_to(FIXTURES.resolve()))
                    for path in FIXTURES.rglob("*.sol")
                    if path.is_file()
                }
                expected = expected_counts(manifest)
                assert set(expected) == inventory
                forms: set[str] = set()
                positives = negatives = 0
                for case in cases:
                    relative = str(case["path"])
                    wanted = int(case["expected_findings"])
                    code, report = run_check(FIXTURES / relative, cwd=work)
                    findings = report.get("findings", [])
                    assert code == 0
                    assert report["schema"] == "openwatch.findings.v1"
                    assert report["analysis_kind"] == "solc-ast-structural-screen"
                    assert not report["errors"]
                    assert len(findings) == wanted
                    assert report["status"] == (
                        "REVIEW_NEEDED" if wanted else "NO_STRUCTURAL_MATCH"
                    )
                    if wanted:
                        positives += 1
                    else:
                        negatives += 1
                    for finding in findings:
                        required = {
                            "type",
                            "detector_id",
                            "severity",
                            "class",
                            "file",
                            "line",
                            "function",
                            "state_variable",
                            "ratchet_form",
                            "reason",
                            "localized_step",
                            "rollback_point",
                            "evidence",
                            "proposed_retry",
                            "proposed_rollback",
                            "proposed_fix_diff",
                            "manual_approval_required",
                            "max_helper_resolved",
                            "confidence",
                        }
                        assert required <= set(finding)
                        assert finding["type"] == "openwatch_finding"
                        assert finding["manual_approval_required"] is True
                        assert finding["proposed_fix_diff"] is None
                        assert relative_finding_path(finding) == relative
                        forms.add(str(finding["ratchet_form"])[:3])
                        if "expected_max_helper_resolved" in case:
                            assert (
                                finding["max_helper_resolved"]
                                is case["expected_max_helper_resolved"]
                            )
                assert forms == {"(a)", "(b)", "(c)", "(d)"}
                assert positives + negatives == len(cases)

            def pragma_fallback() -> None:
                fixture = FIXTURES / "positive" / "PragmaRelaxed.sol"
                before = fixture.read_bytes()
                runtime_temp = work / "parser-temp"
                runtime_temp.mkdir()
                code, report = run_check(
                    fixture,
                    cwd=work,
                    environment={"TMPDIR": str(runtime_temp)},
                )
                assert code == 0 and fixture.read_bytes() == before
                assert report["status"] == "REVIEW_NEEDED"
                assert len(report["findings"]) == 1
                # The exact pragma 0.8.26 is relaxed only when no local 0.8.26 exists;
                # which newer compiler is chosen depends on the machine.
                assert report["requested_pragma"] == "0.8.26"
                assert report["parsed_with"]
                assert report["pragma_relaxed"] == (report["parsed_with"] != "0.8.26")
                finding = report["findings"][0]
                assert finding["line"] == finding["evidence"]["line"] == 15
                assert not any(runtime_temp.iterdir())

            def exit_contract() -> None:
                positive = FIXTURES / "positive" / "ImportedMathMax.sol"
                negative = FIXTURES / "negative" / "ParameterRatchetWithPayout.sol"
                empty = work / "empty"
                empty.mkdir()
                broken = work / "Broken.sol"
                broken.write_text(
                    "pragma solidity ^0.8.24; contract Broken { function x( external {\n",
                    encoding="utf-8",
                )
                assert run_check(positive, "--enforce", cwd=work)[0] == 1
                clean_code, clean = run_check(negative, "--enforce", cwd=work)
                assert clean_code == 0 and clean["status"] == "NO_STRUCTURAL_MATCH"
                empty_code, empty_report = run_check(empty, cwd=work)
                empty_gate, _ = run_check(empty, "--enforce", cwd=work)
                assert empty_code == 0 and empty_report["status"] == "NOT_SCANNED"
                assert empty_gate == 1
                broken_code, broken_report = run_check(broken, cwd=work)
                broken_gate, _ = run_check(broken, "--enforce", cwd=work)
                assert broken_code == 0 and broken_report["status"] == "PARSE_FAILED"
                assert broken_gate == 1 and broken_report["errors"]
                missing_code, missing = run_check(work / "missing", cwd=work)
                missing_gate, _ = run_check(
                    work / "missing", "--enforce", cwd=work
                )
                noarg_code, noargs = run_check(None, cwd=work)
                assert missing_code == noarg_code == 0
                assert missing_gate == 1
                assert missing["status"] == noargs["status"] == "INVALID_TARGET"

            def mutation_proof() -> None:
                source = CHECK.read_text(encoding="utf-8")
                tags = [
                    line.split("# MUT: ", 1)[1].strip()
                    for line in source.splitlines()
                    if "# MUT: " in line
                ]
                killed = 0
                mutant_root = work / "mutants"
                mutant_root.mkdir()
                (work / "solc_project.py").write_bytes(
                    (CHECK_ROOT.parent / "solc_project.py").read_bytes()
                )
                for index, tag in enumerate(tags):
                    mutant = mutant_root / f"check-{index}.py"
                    mutant.write_text(mutate_tag(source, tag), encoding="utf-8")
                    _, report = run_check(FIXTURES, cwd=work, script=mutant)
                    survived = report_matches_manifest(report, manifest)
                    assert not survived, f"mutation survived: {tag}"
                    killed += 1
                assert killed == len(tags) and killed >= 47

            def temporary_cwd() -> None:
                code, report = run_check(
                    FIXTURES / "negative" / "PlainOverwrite.sol", cwd=work
                )
                assert code == 0 and report["status"] == "NO_STRUCTURAL_MATCH"

            def mixed_findings_and_error() -> None:
                mixed = work / "mixed"
                mixed.mkdir()
                (mixed / "Positive.sol").write_bytes(
                    (FIXTURES / "positive" / "ImportedMathMax.sol").read_bytes()
                )
                (mixed / "Broken.sol").write_text(
                    "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
                )
                _, report = run_check(mixed, cwd=work)
                assert report["status"] == "REVIEW_NEEDED"
                assert report["findings"] and report["errors"]
                assert "Broken.sol" in json.dumps(report["errors"])

            def remapped_import() -> None:
                project = FIXTURES / "remapping-project"
                code, report = run_check(project / "src", cwd=work)
                assert code == 0 and report["status"] == "NO_STRUCTURAL_MATCH"
                assert report["summary"]["files_scanned"] == 1
                assert not report["errors"]

            cell("manifest cases once each", manifest_check)
            cell("pragma fallback preserves source", pragma_fallback)
            cell("exit and error contract", exit_contract)
            cell("mutation proof", mutation_proof)
            cell("run from system temporary folder", temporary_cwd)
            cell("findings outrank per-file errors", mixed_findings_and_error)
            cell("Foundry remapping import resolves", remapped_import)
        else:
            for label in (
                "manifest cases once each",
                "pragma fallback preserves source",
                "exit and error contract",
                "mutation proof",
                "run from system temporary folder",
                "findings outrank per-file errors",
                "Foundry remapping import resolves",
            ):
                skip(label)

        def unavailable_compiler() -> None:
            empty_bin = work / "no-solc"
            empty_bin.mkdir()
            environment = {
                "OPENWATCH_SOLC": str(empty_bin),
                "PATH": str(empty_bin),
            }
            code, report = run_check(
                FIXTURES / "negative" / "PlainOverwrite.sol",
                cwd=work,
                environment=environment,
            )
            gated, _ = run_check(
                FIXTURES / "negative" / "PlainOverwrite.sol",
                "--enforce",
                cwd=work,
                environment=environment,
            )
            assert code == 0 and gated == 1
            assert report["status"] == "SOLC_UNAVAILABLE"
            assert "OPENWATCH_SOLC" in report["errors"][0]

        cell("unavailable compiler error verdict", unavailable_compiler)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
