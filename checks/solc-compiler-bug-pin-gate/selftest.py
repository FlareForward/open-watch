#!/usr/bin/env python3
"""Exercise offline solc pin parsing, matching, errors, and mutations."""

from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Sequence
from unittest import mock


CHECK_ROOT = Path(__file__).resolve().parent
CHECK = CHECK_ROOT / "check.py"
FIXTURES = CHECK_ROOT / "fixtures"
DATA = CHECK_ROOT / "data" / "solc-bugs-20261120.json"


def run_check(
    target: Path | None,
    *flags: str,
    cwd: Path,
    script: Path = CHECK,
    environment: dict[str, str] | None = None,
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
    if "--human" in flags:
        return completed.returncode, {}, completed.stdout
    if not completed.stdout.strip():
        raise AssertionError(
            f"check printed no JSON: exit={completed.returncode} stderr={completed.stderr!r}"
        )
    return completed.returncode, json.loads(completed.stdout), completed.stdout


def cell(label: str, test: Callable[[], None]) -> None:
    try:
        test()
    except Exception:
        print(f"FAIL {label}")
        raise
    print(f"PASS {label}")


def finding_for(report: dict[str, object], rule_id: str) -> list[dict[str, str]]:
    return [
        finding
        for finding in report.get("findings", [])
        if isinstance(finding, dict) and finding.get("rule_id") == rule_id
    ]


def assert_rule(
    script: Path,
    target: Path,
    rule_id: str,
    expected: str | None,
    work: Path,
) -> dict[str, object]:
    code, report, _ = run_check(target, cwd=work, script=script)
    assert code == 0 and not report["errors"]
    matches = finding_for(report, rule_id)
    if expected is None:
        assert not matches, (target, rule_id, matches)
    else:
        assert len(matches) == 1 and matches[0]["status"] == expected
    return report


def custom_runtime(
    work: Path,
    label: str,
    snapshot: Sequence[dict[str, object]],
    source: str | None = None,
) -> Path:
    root = work / f"runtime-{label}"
    data_dir = root / "data"
    data_dir.mkdir(parents=True)
    check_path = root / "check.py"
    check_path.write_text(
        source if source is not None else CHECK.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (data_dir / "solc-bugs-20261120.json").write_text(
        json.dumps(list(snapshot)), encoding="utf-8"
    )
    return check_path


def programmatic_report(script: Path, target: Path) -> tuple[int, dict[str, object]]:
    name = f"solc_pin_check_{abs(hash(str(script)))}"
    spec = importlib.util.spec_from_file_location(name, script)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load check module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        code = module.main([str(target), "--json"])
    return code, json.loads(output.getvalue())


def mutation_source(source: str, needle: str, replacement: str) -> str:
    assert source.count(needle) == 1, needle
    mutated = source.replace(needle, replacement, 1)
    compile(mutated, "mutant-check.py", "exec")
    return mutated


def core_oracle(script: Path, work: Path) -> None:
    cases = (
        ("sol2026-2-affected", "SOL-2026-2", "AFFECTED"),
        ("sol2026-2-fixed", "SOL-2026-2", None),
        ("sol2026-2-condition-unmet", "SOL-2026-2", None),
        ("sol2026-3-affected", "SOL-2026-3", "AFFECTED"),
        ("sol2026-3-fixed", "SOL-2026-3", None),
        ("sol2026-3-before-introduced", "SOL-2026-3", None),
        ("sol2026-4-affected", "SOL-2026-4", "AFFECTED"),
        ("sol2026-4-fixed", "SOL-2026-4", None),
        ("sol2026-4-condition-unmet", "SOL-2026-4", None),
        ("sol2026-6-affected", "SOL-2026-6", "AFFECTED"),
        ("sol2026-6-fixed", "SOL-2026-6", None),
        ("sol2026-6-condition-unmet", "SOL-2026-6", None),
    )
    for fixture, rule_id, expected in cases:
        assert_rule(script, FIXTURES / fixture, rule_id, expected, work)


def regression_oracle(script: Path, work: Path) -> None:
    empty_runtime = custom_runtime(work, f"empty-{script.parent.name}", [], script.read_text())
    _, empty_report, _ = run_check(
        FIXTURES / "sol2026-2-affected", cwd=work, script=empty_runtime
    )
    assert empty_report["status"] == "ERROR"
    assert empty_report["errors"][0]["code"] == "SNAPSHOT_EMPTY"

    assert_rule(
        script,
        FIXTURES / "abi-v2-resolution" / "foundry.toml",
        "SOL-2021-2",
        None,
        work,
    )
    assert_rule(
        script, FIXTURES / "abi-v2-resolution", "SOL-2021-2", "AFFECTED", work
    )
    assert_rule(
        script,
        FIXTURES / "abi-v2-default" / "src" / "Probe.sol",
        "SOL-2021-2",
        "AFFECTED",
        work,
    )
    assert_rule(
        script,
        FIXTURES / "evm-gte-later" / "src" / "Probe.sol",
        "SOL-2026-1",
        "AFFECTED",
        work,
    )
    assert_rule(
        script,
        FIXTURES / "evm-unknown",
        "SOL-2026-1",
        "POSSIBLY_AFFECTED",
        work,
    )
    assert_rule(
        script,
        FIXTURES / "evm-gte-unmet" / "src" / "Probe.sol",
        "SOL-2026-1",
        None,
        work,
    )

    equal_snapshot = [
        {
            "uid": "TEST-EVM-EQ",
            "name": "EVM equality fixture",
            "fixed": "0.8.34",
            "introduced": "0.8.28",
            "severity": "medium",
            "link": "https://example.com/compiler-bug",
            "conditions": {"evmVersion": "cancun"},
        }
    ]
    equal_runtime = custom_runtime(
        work, f"equal-{script.parent.name}", equal_snapshot, script.read_text()
    )
    assert_rule(
        equal_runtime,
        FIXTURES / "sol2026-1-handoff",
        "TEST-EVM-EQ",
        "AFFECTED",
        work,
    )

    lte_snapshot = [
        {
            "uid": "TEST-EVM-LTE",
            "name": "EVM boundary fixture",
            "fixed": "0.8.34",
            "introduced": "0.8.28",
            "severity": "medium",
            "link": "https://example.com/compiler-bug",
            "conditions": {"evmVersion": "<=cancun"},
        }
    ]
    lte_runtime = custom_runtime(
        work, f"lte-{script.parent.name}", lte_snapshot, script.read_text()
    )
    assert_rule(
        lte_runtime,
        FIXTURES / "evm-gte-unmet",
        "TEST-EVM-LTE",
        "AFFECTED",
        work,
    )
    assert_rule(
        lte_runtime,
        FIXTURES / "sol2026-1-handoff",
        "TEST-EVM-LTE",
        "AFFECTED",
        work,
    )
    assert_rule(
        lte_runtime,
        FIXTURES / "evm-gte-later",
        "TEST-EVM-LTE",
        None,
        work,
    )

    string_snapshot = [
        {
            "uid": "TEST-NON-EVM-STRING",
            "name": "String condition fixture",
            "fixed": "0.8.34",
            "introduced": "0.8.28",
            "severity": "medium",
            "link": "https://example.com/compiler-bug",
            "conditions": {"optimizer": "false"},
        }
    ]
    string_runtime = custom_runtime(
        work, f"string-{script.parent.name}", string_snapshot, script.read_text()
    )
    assert_rule(
        string_runtime,
        FIXTURES / "sol2026-1-handoff",
        "TEST-NON-EVM-STRING",
        None,
        work,
    )

    future_snapshot = [
        {
            "uid": "TEST-UNCONFIRMED",
            "name": "Future fix fixture",
            "fixed": "0.8.40",
            "introduced": "0.8.19",
            "severity": "medium",
            "link": "https://example.com/compiler-bug",
            "conditions": {"yulOptimizer": True},
        }
    ]
    future_runtime = custom_runtime(
        work, f"future-{script.parent.name}", future_snapshot, script.read_text()
    )
    _, future_report, _ = run_check(
        FIXTURES / "sol2026-7-confirmed", cwd=work, script=future_runtime
    )
    assert future_report["status"] == "UNCONFIRMED"
    assert future_report["findings"] == []

    _, _, text = run_check(
        FIXTURES / "sol2026-2-affected", "--human", cwd=work, script=script
    )
    assert "uid=SOL-2026-2" in text and "range=[0.7.2,0.8.36)" in text
    _, _, unbounded = run_check(
        FIXTURES / "sol2026-5-handoff", "--human", cwd=work, script=script
    )
    assert "uid=SOL-2026-5" in unbounded and "range=[unbounded,0.8.37)" in unbounded

    code, report = programmatic_report(
        script, FIXTURES / "sol2026-2-affected" / "src" / "Probe.sol"
    )
    assert code == 0 and report["status"] == "AFFECTED"
    assert finding_for(report, "SOL-2026-2")


def full_oracle(script: Path, work: Path) -> None:
    core_oracle(script, work)
    regression_oracle(script, work)


def main() -> int:
    sys.dont_write_bytecode = True
    snapshot = json.loads(DATA.read_text(encoding="utf-8"))

    with tempfile.TemporaryDirectory(prefix="solc-pin-selftest-") as temporary:
        work = Path(temporary)

        def snapshot_schema() -> None:
            assert isinstance(snapshot, list) and len(snapshot) == 69
            assert all(
                isinstance(item, dict)
                and all(item.get(field) for field in ("uid", "name", "link", "fixed", "severity"))
                and "summary" not in item
                for item in snapshot
            )
            assert "20261120" in DATA.name
            source = CHECK.read_text(encoding="utf-8")
            assert 'FETCH_DATE = "2026-11-20"' in source

        cell("offline snapshot schema and filename", snapshot_schema)

        def snapshot_age() -> None:
            spec = importlib.util.spec_from_file_location("solc_pin_age", CHECK)
            assert spec is not None and spec.loader is not None
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            with mock.patch.dict(os.environ, {"SNAPSHOT_TODAY": "2026-11-20"}):
                assert module.snapshot_age_days() == 0
            with mock.patch.dict(os.environ, {"SNAPSHOT_TODAY": "2026-12-05"}):
                assert module.snapshot_age_days() == 15

        cell("offline snapshot age boundaries", snapshot_age)
        cell("core labeled fixtures", lambda: core_oracle(CHECK, work))

        def json_file_targets() -> None:
            expected = {
                "sol2026-2-affected": {
                    "SOL-2026-2",
                    "SOL-2026-3",
                    "SOL-2026-4",
                    "SOL-2026-6",
                    "SOL-2026-8",
                },
                "sol2026-4-affected": {"SOL-2026-4", "SOL-2026-6", "SOL-2026-8"},
                "sol2026-6-fixed": set(),
                "pragma-parser-smoke": {"SOL-2026-3", "SOL-2026-5", "SOL-2026-8"},
                "sol2026-7-confirmed": {"SOL-2026-7", "SOL-2026-8"},
            }
            for fixture, rule_ids in expected.items():
                source_name = "Main.sol" if fixture == "file-target-range-error" else "Probe.sol"
                code, report, _ = run_check(
                    FIXTURES / fixture / "src" / source_name, cwd=work
                )
                assert code == 0 and report["schema"] == "openwatch.findings.v1"
                assert not report["errors"]
                assert {item["rule_id"] for item in report["findings"]} == rule_ids
                assert report["status"] == ("AFFECTED" if rule_ids else "CLEAN")
            _, error_report, _ = run_check(
                FIXTURES / "file-target-range-error" / "src" / "Main.sol",
                cwd=work,
            )
            assert error_report["status"] == "ERROR"
            assert error_report["errors"][0]["code"] == "SOLC_VERSION_UNRESOLVED"

        cell("JSON file-target assertions", json_file_targets)

        def findings_grouped_across_files() -> None:
            project = work / "grouped-project"
            source_dir = project / "src"
            source_dir.mkdir(parents=True)
            (project / "foundry.toml").write_text(
                '[profile.default]\nsolc_version = "0.8.35"\n',
                encoding="utf-8",
            )
            for index in range(3):
                (source_dir / f"Probe{index}.sol").write_text(
                    "// SPDX-License-Identifier: MIT\n"
                    "pragma solidity ^0.8.20;\n"
                    f"contract Probe{index} {{}}\n",
                    encoding="utf-8",
                )
            four_bugs = [
                {
                    "uid": f"TEST-GROUP-{index}",
                    "name": f"Grouped bug {index}",
                    "fixed": "0.8.36",
                    "introduced": "0.8.20",
                    "severity": "medium",
                    "link": f"https://example.com/grouped-{index}",
                }
                for index in range(4)
            ]
            runtime = custom_runtime(work, "grouped-files", four_bugs)
            code, report, output = run_check(source_dir, cwd=work, script=runtime)
            assert code == 0 and report["status"] == "AFFECTED"
            assert len(report["findings"]) == 4
            keys = {
                tuple(finding[field] for field in ("link", "name", "rule_id", "severity", "status"))
                for finding in report["findings"]
            }
            assert len(keys) == 4
            assert all(len(finding["files"]) == 3 for finding in report["findings"])
            assert all(
                item["file"].startswith("Probe")
                and item["version"] == "0.8.35"
                and item["pragma"] == "^0.8.20"
                for finding in report["findings"]
                for item in finding["files"]
            )
            assert str(project) not in output

        cell("compiler bugs are grouped across affected files", findings_grouped_across_files)

        def sibling_configuration_is_out_of_scope() -> None:
            project = work / "configuration-scope"
            named = project / "named"
            sibling = project / "sibling"
            named.mkdir(parents=True)
            sibling.mkdir()
            (project / "foundry.toml").write_text(
                '[profile.default]\nsolc_version = "0.8.39"\n',
                encoding="utf-8",
            )
            (named / "Probe.sol").write_text(
                "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Probe {}\n",
                encoding="utf-8",
            )
            (sibling / "foundry.toml").write_text(
                '[profile.default]\nsolc_version = "0.8.35"\n',
                encoding="utf-8",
            )
            (sibling / "Other.sol").write_text(
                "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Other {}\n",
                encoding="utf-8",
            )
            code, report, _ = run_check(named, cwd=work)
            assert code == 0 and report["status"] == "CLEAN"
            assert report["findings"] == []

        cell("sibling configuration is outside the named folder", sibling_configuration_is_out_of_scope)
        cell("survivor regression assertions", lambda: regression_oracle(CHECK, work))

        def parser_assertions() -> None:
            _, _, hardhat = run_check(
                FIXTURES / "hardhat-parser-smoke", "--human", cwd=work
            )
            assert "uid=SOL-2026-2" in hardhat and "evmVersion=cancun" in hardhat
            _, _, pragma = run_check(
                FIXTURES / "pragma-parser-smoke", "--human", cwd=work
            )
            assert "uid=SOL-2026-3" in pragma and "uid=SOL-2026-2" not in pragma

        cell("Hardhat and pragma parser assertions", parser_assertions)

        def handoff_assertions() -> None:
            _, _, sol1 = run_check(
                FIXTURES / "sol2026-1-handoff", "--human", cwd=work
            )
            _, _, sol5 = run_check(
                FIXTURES / "sol2026-5-handoff", "--human", cwd=work
            )
            assert "uid=SOL-2026-1 detector=solc-tstore-sstore-collision-audit" in sol1
            assert "uid=SOL-2026-5 detector=memory-bytes-element-delete-overclear-audit" in sol5
            confirmed = assert_rule(
                CHECK,
                FIXTURES / "sol2026-7-confirmed",
                "SOL-2026-7",
                "AFFECTED",
                work,
            )
            assert confirmed["status"] == "AFFECTED"
            future = [
                {
                    "uid": "TEST-UNCONFIRMED",
                    "name": "Future fix fixture",
                    "fixed": "0.8.40",
                    "introduced": "0.8.19",
                    "severity": "medium",
                    "link": "https://example.com/compiler-bug",
                    "conditions": {"yulOptimizer": True},
                }
            ]
            runtime = custom_runtime(work, "unconfirmed", future)
            code, report, _ = run_check(
                FIXTURES / "sol2026-7-confirmed", "--enforce", cwd=work, script=runtime
            )
            assert code == 0 and report["status"] == "UNCONFIRMED"
            assert report["findings"] == []

        cell("handoff, confirmed, and unconfirmed assertions", handoff_assertions)

        def exit_errors() -> None:
            assert run_check(
                FIXTURES / "sol2026-2-affected", "--enforce", cwd=work
            )[0] == 1
            assert run_check(
                FIXTURES / "sol2026-6-fixed", "--enforce", cwd=work
            )[0] == 0
            empty = work / "empty"
            empty.mkdir()
            code, report, _ = run_check(empty, cwd=work)
            gated, _, _ = run_check(empty, "--enforce", cwd=work)
            assert code == 0 and gated == 1 and report["status"] == "ERROR"
            assert report["errors"][0]["code"] == "EMPTY_INPUT"
            missing = work / "missing"
            code, report, _ = run_check(missing, cwd=work)
            gated, _, _ = run_check(missing, "--enforce", cwd=work)
            noarg_code, noargs, _ = run_check(None, cwd=work)
            assert code == noarg_code == 0 and gated == 1
            assert report["errors"][0]["code"] == "INPUT_UNREADABLE"
            assert noargs["errors"][0]["code"] == "INPUT_UNREADABLE"

        cell("exit and named error assertions", exit_errors)

        def denied_parent_and_required_file() -> None:
            home_str = str(Path.home())
            work_str = str(work.resolve())

            # Project boundary stops upward walk at .git so an outer unrelated config is ignored.
            outer = work / "outer-workspace"
            repo = outer / "bounded-repo"
            repo_src = repo / "src"
            repo_src.mkdir(parents=True)
            (outer / "foundry.toml").write_text(
                '[profile.default]\nsolc_version = "0.8.35"\n',
                encoding="utf-8",
            )
            (repo / ".git").mkdir()
            bounded_sol = repo_src / "Probe.sol"
            bounded_sol.write_text(
                "// SPDX-License-Identifier: MIT\npragma solidity 0.8.39;\ncontract Probe {}\n",
                encoding="utf-8",
            )
            code, report, output = run_check(bounded_sol, cwd=work)
            assert code == 0 and report["status"] == "CLEAN" and not report["errors"]
            assert home_str not in output and work_str not in output

            # Denied optional parent (chmod 0o111) must not fail or leak parent paths.
            denied_parent = work / "denied-parent"
            standalone_src = denied_parent / "standalone" / "src"
            standalone_src.mkdir(parents=True)
            standalone_sol = standalone_src / "Probe.sol"
            standalone_sol.write_text(
                "// SPDX-License-Identifier: MIT\npragma solidity 0.8.35;\ncontract Probe {}\n",
                encoding="utf-8",
            )
            configured_project = denied_parent / "configured"
            configured_src = configured_project / "src"
            configured_src.mkdir(parents=True)
            (configured_project / "foundry.toml").write_text(
                '[profile.default]\nsolc_version = "0.8.39"\n',
                encoding="utf-8",
            )
            configured_sol = configured_src / "Probe.sol"
            configured_sol.write_text(
                "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Probe {}\n",
                encoding="utf-8",
            )
            denied_parent.chmod(0o111)
            try:
                code, report, output = run_check(standalone_sol, cwd=work)
                assert code == 0 and report["status"] == "AFFECTED" and not report["errors"]
                assert finding_for(report, "SOL-2026-3")
                assert home_str not in output and work_str not in output and "denied-parent" not in output

                code, report, output = run_check(configured_sol, cwd=work)
                assert code == 0 and report["status"] == "CLEAN" and not report["errors"]
                assert home_str not in output and work_str not in output and "denied-parent" not in output
            finally:
                denied_parent.chmod(0o755)

            # Seatbelt-style EPERM on an optional ancestor during programmatic run.
            spec = importlib.util.spec_from_file_location("solc_pin_denied_parent", CHECK)
            assert spec is not None and spec.loader is not None
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            real_has_marker = module.has_project_marker

            def eperm_on_parent(directory: Path) -> bool:
                if directory.resolve() == denied_parent.resolve():
                    raise module.DetectorError(
                        "INPUT_UNREADABLE",
                        "%s: Operation not permitted" % module.safe_path_label(directory),
                    )
                return real_has_marker(directory)

            buf = io.StringIO()
            with mock.patch.object(module, "has_project_marker", side_effect=eperm_on_parent), \
                    contextlib.redirect_stdout(buf):
                code = module.main([str(standalone_sol), "--json"])
            raw = buf.getvalue()
            report = json.loads(raw)
            assert code == 0 and report["status"] == "AFFECTED" and not report["errors"]
            assert home_str not in raw and work_str not in raw

            # Denied required file (chmod 0o000) must stay an explicit error with no machine path.
            req_project = work / "denied-required"
            req_src = req_project / "src"
            req_src.mkdir(parents=True)
            req_foundry = req_project / "foundry.toml"
            req_foundry.write_text(
                '[profile.default]\nsolc_version = "0.8.39"\n',
                encoding="utf-8",
            )
            req_sol = req_src / "Secret.sol"
            req_sol.write_text(
                "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Secret {}\n",
                encoding="utf-8",
            )
            if os.geteuid() != 0:
                req_sol.chmod(0o000)
                try:
                    code, report, output = run_check(req_sol, cwd=work)
                    gated, _, gated_output = run_check(req_sol, "--enforce", cwd=work)
                    assert code == 0 and gated == 1
                    assert report["status"] == "ERROR"
                    assert report["errors"][0]["code"] == "INPUT_UNREADABLE"
                    assert home_str not in output and work_str not in output
                    assert home_str not in gated_output and work_str not in gated_output

                    dir_code, dir_report, dir_output = run_check(req_project, "--enforce", cwd=work)
                    assert dir_code == 1 and dir_report["status"] == "ERROR"
                    assert dir_report["errors"][0]["code"] == "INPUT_UNREADABLE"
                    assert home_str not in dir_output and work_str not in dir_output
                finally:
                    req_sol.chmod(0o644)

                req_foundry.chmod(0o000)
                try:
                    cfg_code, cfg_report, cfg_output = run_check(req_sol, "--enforce", cwd=work)
                    assert cfg_code == 1 and cfg_report["status"] == "ERROR"
                    assert cfg_report["errors"][0]["code"] == "INPUT_UNREADABLE"
                    assert home_str not in cfg_output and work_str not in cfg_output
                finally:
                    req_foundry.chmod(0o644)

                denied_dir = work / "denied-target-dir"
                denied_dir.mkdir()
                denied_dir.chmod(0o000)
                try:
                    dd_code, dd_report, dd_output = run_check(denied_dir, "--enforce", cwd=work)
                    assert dd_code == 1 and dd_report["status"] == "ERROR"
                    assert dd_report["errors"][0]["code"] == "INPUT_UNREADABLE"
                    assert home_str not in dd_output and work_str not in dd_output
                finally:
                    denied_dir.chmod(0o755)

            # Even if an OSError carries an absolute home filename, JSON error never embeds it.
            fake_home_file = Path.home() / "private-required" / "Secret.sol"
            buf = io.StringIO()
            with mock.patch.object(
                Path,
                "read_text",
                side_effect=PermissionError(13, "Permission denied", str(fake_home_file)),
            ), contextlib.redirect_stdout(buf):
                code = module.main([str(req_sol), "--enforce", "--json"])
            raw = buf.getvalue()
            report = json.loads(raw)
            assert code == 1 and report["status"] == "ERROR"
            assert report["errors"][0]["code"] == "INPUT_UNREADABLE"
            assert home_str not in raw and work_str not in raw

        cell("denied optional parent and denied required input regressions", denied_parent_and_required_file)

        def offline_static() -> None:
            tree = ast.parse(CHECK.read_text(encoding="utf-8"))
            imports: set[str] = set()
            calls: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name.split(".", 1)[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.add((node.module or "").split(".", 1)[0])
                elif isinstance(node, ast.Call):
                    calls.add(
                        node.func.id
                        if isinstance(node.func, ast.Name)
                        else getattr(node.func, "attr", "")
                    )
            assert not imports & {"urllib", "requests", "httpx", "socket", "subprocess"}
            assert "system" not in calls and "popen" not in calls

        cell("offline read-only static check", offline_static)

        source = CHECK.read_text(encoding="utf-8")
        survivor_mutations = (
            (
                "    if not isinstance(data, list) or not data:",
                "    if not isinstance(data, list) and not data:",
            ),
            (
                '    if not target.exists() or (target.is_file() and target.suffix.lower() != ".sol"):',
                '    if not target.exists() or (target.is_file() or target.suffix.lower() != ".sol"):',
            ),
            (
                "    abi_v2 = version >= Version(0, 8, 0) or experimental_abi_v2",
                "    abi_v2 = version >= Version(0, 8, 0) and experimental_abi_v2",
            ),
            (
                '    comparison = match.group(1) or "=="',
                '    comparison = match.group(1) and "=="',
            ),
            (
                "    if actual_name not in EVM_RANK or required_name not in EVM_RANK:",
                "    if actual_name not in EVM_RANK and required_name not in EVM_RANK:",
            ),
            (
                '        "<=": left <= right,',
                '        "<=": left < right,',
            ),
            (
                '        if key == "evmVersion" and isinstance(expected, str):',
                '        if key == "evmVersion" or isinstance(expected, str):',
            ),
            (
                "                return False, []",
                "                return True, []",
            ),
            (
                '            range_start = bug.get("introduced") or "unbounded"',
                '            range_start = bug.get("introduced") and "unbounded"',
            ),
            (
                "    args = parse_args(argv)",
                "    args = parse_args()",
            ),
        )

        def mutation_group(label: str, mutations: Sequence[tuple[str, str]]) -> None:
            mutant_root = work / label
            mutant_root.mkdir()
            killed = 0
            survivors: list[int] = []
            for index, (needle, replacement) in enumerate(mutations):
                mutated = mutation_source(source, needle, replacement)
                script = custom_runtime(
                    mutant_root, str(index), snapshot, source=mutated
                )
                try:
                    full_oracle(script, mutant_root)
                except Exception:
                    killed += 1
                else:
                    survivors.append(index)
            assert killed == len(mutations), survivors

        cell(
            "survivor mutation proof",
            lambda: mutation_group("survivor-mutants", survivor_mutations),
        )

        legacy_mutations = (
            (
                "    if introduced is not None and compiler < introduced:  # MUTATION_ANCHOR: introduced-bound",
                "    if False:  # changed introduced bound",
            ),
            (
                "    if fixed is not None and compiler >= fixed:  # MUTATION_ANCHOR: fixed-bound",
                "    if False:  # changed fixed bound",
            ),
            (
                "        matched, unknown = conditions_match(required, compiler.settings)  # MUTATION_ANCHOR: conditions",
                "        matched, unknown = True, []  # changed condition match",
            ),
            (
                '        if status in {"AFFECTED", "POSSIBLY_AFFECTED"}:  # MUTATION_ANCHOR: json-findings-filter',
                "        if True:  # changed findings filter",
            ),
        )
        cell(
            "range and finding mutation proof",
            lambda: mutation_group("range-mutants", legacy_mutations),
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
