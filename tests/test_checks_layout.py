from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHECKS = ROOT / "checks"
INTERNAL_WORDS_FILE = ROOT / ".work" / "internal-words.txt"


def internal_words() -> tuple[str, ...]:
    """Words the maintainers refuse in tracked files, one per line in an untracked file.

    The file is kept outside version control on purpose. When it is absent the
    word test is skipped; the leak scanner and the other layout rules still run.
    """
    if not INTERNAL_WORDS_FILE.is_file():
        return ()
    lines = INTERNAL_WORDS_FILE.read_text(encoding="utf-8").splitlines()
    return tuple(line.strip() for line in lines if line.strip() and not line.startswith("#"))
DYNAMIC_STATUS_DOCUMENTATION_ONLY = {
    "exact-output-inverse-rounding-audit": "status is assigned through keyed writes to the report",
    "forge-expectrevert-vacuous-match-gate": "status is selected from an ordered runtime status list",
    "quorum-over-candidate-set-not-verified-set-audit": "status is returned by a runtime metrics helper",
    "reversible-rate-ratchet-audit": "status is passed through the report construction helper",
    "self-referential-slippage-bound-audit": "status is selected from a runtime list of named constants",
    "solc-compiler-bug-pin-gate": "status is passed through the JSON output helper",
    "solady-oz-unreleased-dirty-bits-fix-pin-audit": "status is carried inside the summary document",
    "vyper-compiler-bug-pin-gate": "status is passed through the output function",
}
COPYLEFT_LICENSE_MARKERS = (
    "GNU Affero",
    "GNU General Public License",
    "AGPL",
    "GPL-3",
    "GPL-2",
)
COMPILER_DEPENDENT_CHECKS = {
    "access-control-missing-detector",
    "erc4626-rate-as-oracle-audit",
    "erc4626-vault-inflation-audit",
    "guarded-delegatecall-discriminator",
    "oracle-quorum-and-collateral-depth-audit",
    "token-moves-pair-balance-then-sync-audit",
    "zero-state-branch-full-balance-payout-audit",
}

RUNNER_SPEC = importlib.util.spec_from_file_location("openwatch_run_all", CHECKS / "run_all.py")
if RUNNER_SPEC is None or RUNNER_SPEC.loader is None:
    raise RuntimeError("could not load checks/run_all.py")
run_all = importlib.util.module_from_spec(RUNNER_SPEC)
sys.modules[RUNNER_SPEC.name] = run_all
RUNNER_SPEC.loader.exec_module(run_all)
WORDING_SPEC = importlib.util.spec_from_file_location("openwatch_wording", CHECKS / "wording.py")
if WORDING_SPEC is None or WORDING_SPEC.loader is None:
    raise RuntimeError("could not load checks/wording.py")
wording = importlib.util.module_from_spec(WORDING_SPEC)
sys.modules[WORDING_SPEC.name] = wording
WORDING_SPEC.loader.exec_module(wording)


def check_directories() -> list[Path]:
    return sorted(
        path
        for path in CHECKS.iterdir()
        if path.is_dir() and not path.name.startswith(".") and path.name != "__pycache__"
    )


def literal_strings(node: ast.AST, constants: dict[str, str] | None = None) -> set[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, ast.Name) and constants and node.id in constants:
        return {constants[node.id]}
    if isinstance(node, ast.IfExp):
        return literal_strings(node.body, constants) | literal_strings(node.orelse, constants)
    return set()


def emitted_status_literals(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    statuses: set[str] = set()
    constants: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                constants[target.id] = node.value.value
    scopes: list[ast.AST] = [tree]
    scopes.extend(
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    )
    for scope in scopes:
        nodes: list[ast.AST] = []
        pending = list(ast.iter_child_nodes(scope))
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            nodes.append(node)
            pending.extend(ast.iter_child_nodes(node))

        status_names: set[str] = set()
        for node in nodes:
            if not isinstance(node, ast.Dict):
                continue
            entries = {
                key.value: value
                for key, value in zip(node.keys, node.values)
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            }
            if "schema" not in entries:
                continue
            for key in ("status", "overall_status"):
                value = entries.get(key)
                if value is None:
                    continue
                statuses.update(literal_strings(value, constants))
                if isinstance(value, ast.Name):
                    status_names.add(value.id)
        for node in nodes:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(target, ast.Name) and target.id in status_names for target in targets):
                statuses.update(literal_strings(node.value, constants))

    summary_parameters: dict[str, int] = {}
    for function in (
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        if "summary" not in function.name:
            continue
        parameters = [*function.args.posonlyargs, *function.args.args]
        for node in ast.walk(function):
            if not isinstance(node, ast.Dict):
                continue
            for key, value in zip(node.keys, node.values):
                if not (
                    isinstance(key, ast.Constant)
                    and key.value in {"status", "overall_status"}
                    and isinstance(value, ast.Name)
                ):
                    continue
                for index, parameter in enumerate(parameters):
                    if parameter.arg == value.id:
                        summary_parameters[function.name] = index
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        index = summary_parameters.get(node.func.id)
        if index is not None and index < len(node.args):
            statuses.update(literal_strings(node.args[index], constants))

    return statuses


def json_documents(output: str) -> list[dict]:
    try:
        document = json.loads(output)
    except json.JSONDecodeError:
        return [json.loads(line) for line in output.splitlines() if line.strip()]
    return [document]


class ChecksLayoutTests(unittest.TestCase):
    def test_each_check_has_the_public_layout(self) -> None:
        directories = check_directories()
        self.assertEqual(len(directories), 68)
        for directory in directories:
            with self.subTest(check=directory.name):
                for filename in ("check.py", "README.md", "selftest.py"):
                    self.assertTrue((directory / filename).is_file(), f"missing {directory / filename}")

    def test_each_check_readme_has_required_headings(self) -> None:
        required = {
            "## What it catches",
            "## How to run",
            "## How to read the output",
            "## What it does not catch",
            "## Source",
        }
        for directory in check_directories():
            readme = (directory / "README.md").read_text(encoding="utf-8")
            headings = set(re.findall(r"^## .+$", readme, re.MULTILINE))
            with self.subTest(check=directory.name):
                self.assertEqual(sorted(required - headings), [])

    def test_no_check_imports_slither_at_module_top_level(self) -> None:
        for directory in check_directories():
            path = directory / "check.py"
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            imported: list[str] = []
            for node in tree.body:
                if isinstance(node, ast.Import):
                    imported.extend(alias.name for alias in node.names if alias.name == "slither" or alias.name.startswith("slither."))
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    if module == "slither" or module.startswith("slither."):
                        imported.append(module)
            with self.subTest(check=directory.name):
                self.assertEqual(imported, [])

    def test_checks_contain_no_empty_directories(self) -> None:
        empty = sorted(
            path.relative_to(ROOT)
            for path in CHECKS.rglob("*")
            if path.is_dir() and not any(path.iterdir())
        )
        self.assertEqual(empty, [])

    def test_tracked_files_contain_no_internal_words(self) -> None:
        words = internal_words()
        if not words:
            self.skipTest("no maintainer word list at .work/internal-words.txt")
        pattern = re.compile("|".join(re.escape(word) for word in words), re.IGNORECASE)
        listed = subprocess.run(
            ["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True
        ).stdout.decode("utf-8")
        tracked = [ROOT / name for name in listed.split("\0") if name]
        self.assertGreater(len(tracked), 1000)
        for path in sorted(tracked):
            if not path.is_file() or path == Path(__file__).resolve():
                continue
            if path.suffix in {".png", ".jpg", ".gif", ".ico", ".zip"}:
                continue
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text(encoding="utf-8")
                match = pattern.search(text)
                self.assertIsNone(match, f"{path.relative_to(ROOT)} contains {match.group(0)!r}" if match else "")

    def test_checks_contain_no_shell_files(self) -> None:
        shell_files = sorted(path.relative_to(ROOT) for path in CHECKS.rglob("*.sh"))
        self.assertEqual(shell_files, [])

    def test_checks_contain_no_javascript_files(self) -> None:
        javascript_files = sorted(
            path.relative_to(ROOT)
            for path in CHECKS.rglob("*")
            if path.is_file() and path.suffix in {".js", ".mjs"}
        )
        self.assertEqual(javascript_files, [])

    def test_checks_contain_no_copyleft_license_headers(self) -> None:
        for path in sorted(CHECKS.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text(encoding="utf-8")
                matches = [marker for marker in COPYLEFT_LICENSE_MARKERS if marker in text]
                self.assertEqual(matches, [], f"{path.relative_to(ROOT)} contains {matches}")

    def test_checks_contain_no_unlicensed_solidity_headers(self) -> None:
        marker = "SPDX-License-Identifier: " + "UNLICENSED"
        for path in sorted(CHECKS.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn(marker, text, f"{path.relative_to(ROOT)} contains {marker!r}")

    def test_each_check_prints_openwatch_json_from_another_directory(self) -> None:
        with tempfile.TemporaryDirectory() as workdir:
            for directory in check_directories():
                target = directory / "fixtures" if (directory / "fixtures").is_dir() else directory
                command = [sys.executable, "-B", str(directory / "check.py"), str(target)]
                with self.subTest(check=directory.name):
                    completed = subprocess.run(
                        command, cwd=workdir, capture_output=True, text=True, check=False
                    )
                    documents = json_documents(completed.stdout)
                    self.assertTrue(documents)
                    for document in documents:
                        self.assertTrue(document["schema"].startswith("openwatch."))
                        status = run_all.document_status(document)
                        self.assertIn(run_all.verdict_for(status), {"clean", "review", "error"})

    def test_every_fixture_result_uses_review_wording_without_rating_labels(self) -> None:
        rating_words = {"critical", "high", "medium", "low", "info"}
        legacy_labels = rating_words | {"affected", "fail"}
        source_fields = {"code", "evidence", "snippet", "source", "source_text"}

        def inspect(
            value: object, path: tuple[str, ...] = (), source_text: bool = False
        ) -> list[str]:
            problems: list[str] = []
            if isinstance(value, dict):
                for key, item in value.items():
                    tokens = set(filter(None, re.split(r"[^a-z]+", key.lower())))
                    if key != "solidity_team_rating" and (
                        key.lower() in {
                            "severity",
                            "confidence",
                            "by_severity",
                            "affected",
                            "fail",
                        }
                        or tokens & rating_words
                    ):
                        problems.append("/".join((*path, key)))
                    if (
                        key != "solidity_team_rating"
                        and key not in source_fields
                        and isinstance(item, str)
                        and item.strip().lower() in legacy_labels
                    ):
                        problems.append("/".join((*path, key)) + "=" + item)
                    problems.extend(
                        inspect(
                            item,
                            (*path, key),
                            source_text=key in source_fields and isinstance(item, (str, list)),
                        )
                    )
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    if (
                        not source_text
                        and isinstance(item, str)
                        and item.strip().lower() in legacy_labels
                    ):
                        problems.append("/".join((*path, str(index))) + "=" + item)
                    problems.extend(inspect(item, (*path, str(index)), source_text))
            return problems

        for directory in check_directories():
            target = directory / "fixtures" if (directory / "fixtures").is_dir() else directory
            completed = subprocess.run(
                [sys.executable, "-B", str(directory / "check.py"), str(target)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            with self.subTest(check=directory.name):
                document = json.loads(completed.stdout)
                self.assertEqual(inspect(document), [])
                for finding in wording.findings_in(document):
                    self.assertEqual(finding.get("verdict"), "review")
                    self.assertIsInstance(finding.get("why"), str)
                    words = re.findall(r"\b[\w'-]+\b", finding["why"])
                    self.assertGreaterEqual(len(words), 5, finding)
                    self.assertNotIn("pattern matched this code", finding["why"].lower())
                    self.assertIn(finding.get("basis"), wording.BASES)
                    self.assertTrue(
                        finding["why"][0].isupper()
                        or wording._CODE_PREFIX_RE.match(finding["why"]),
                        finding,
                    )

    def test_public_findings_exclude_cleared_rows_and_match_sweep_counts(self) -> None:
        clearance = re.compile(
            r"\b(?:(?:was|is|has been|marked) (?:cleared|passed|suppressed)|guard was found)\b",
            re.IGNORECASE,
        )
        cleared_statuses = {"clean", "cleared", "pass", "passed", "safe", "suppressed"}
        for directory in check_directories():
            target = directory / "fixtures" if (directory / "fixtures").is_dir() else directory
            completed = subprocess.run(
                [sys.executable, "-B", str(directory / "check.py"), str(target)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            with self.subTest(check=directory.name):
                document = json.loads(completed.stdout)
                findings = document.get("findings")
                self.assertIsInstance(findings, list)
                assert isinstance(findings, list)
                for finding in findings:
                    self.assertIsInstance(finding, dict)
                    assert isinstance(finding, dict)
                    self.assertNotIn(str(finding.get("status", "")).lower(), cleared_statuses)
                    self.assertNotRegex(str(finding.get("why", "")), clearance)
                cleared = document.get("cleared", [])
                self.assertIsInstance(cleared, list)
                for row in cleared:
                    self.assertIsInstance(row, dict)
                    assert isinstance(row, dict)
                    self.assertIsInstance(row.get("why"), str)
                    self.assertTrue(row["why"])
                    self.assertNotIn("verdict", row)
                sweep, failed, _detail = run_all.run_check(directory, target)
                self.assertFalse(failed)
                self.assertEqual(sweep["findings"], len(findings))

    def test_review_prompts_remain_findings(self) -> None:
        cases = {
            "envor-silent-fallback-audit": ("code", "ENVOR_BENIGN_DEFAULT", 2),
            "nft-mint-sale-lifecycle-audit": ("why", "Review prompt:", 15),
        }
        for name, (field, value, expected) in cases.items():
            directory = CHECKS / name
            completed = subprocess.run(
                [sys.executable, "-B", str(directory / "check.py"), str(directory / "fixtures")],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            findings = json.loads(completed.stdout)["findings"]
            with self.subTest(check=name):
                self.assertEqual(
                    sum(str(finding.get(field, "")).startswith(value) for finding in findings),
                    expected,
                )

    def test_compiler_free_fixture_json_is_hash_seed_independent(self) -> None:
        def without_volatile_fields(value: object) -> object:
            if isinstance(value, dict):
                return {
                    key: without_volatile_fields(item)
                    for key, item in value.items()
                    if key != "generated_at"
                }
            if isinstance(value, list):
                return [without_volatile_fields(item) for item in value]
            return value

        seeds = ("1", "17", "997")
        for directory in check_directories():
            if directory.name in COMPILER_DEPENDENT_CHECKS:
                continue
            target = directory / "fixtures" if (directory / "fixtures").is_dir() else directory
            documents: list[object] = []
            return_codes: list[int] = []
            for seed in seeds:
                environment = os.environ.copy()
                environment["PYTHONHASHSEED"] = seed
                completed = subprocess.run(
                    [sys.executable, "-B", str(directory / "check.py"), str(target)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                    env=environment,
                )
                return_codes.append(completed.returncode)
                documents.append(without_volatile_fields(json.loads(completed.stdout)))
            with self.subTest(check=directory.name):
                self.assertEqual(return_codes, [return_codes[0]] * len(seeds))
                self.assertEqual(documents, [documents[0]] * len(seeds))

    def test_public_fixture_documents_preserve_internal_findings_and_exit_codes(self) -> None:
        def identity(finding: dict) -> tuple[object, object, object]:
            file_name = next(
                (
                    finding.get(key)
                    for key in ("file", "path", "source_file", "repo")
                    if finding.get(key) is not None
                ),
                None,
            )
            if file_name is None and isinstance(finding.get("files"), list):
                file_name = tuple(
                    item.get("file")
                    for item in finding["files"]
                    if isinstance(item, dict) and item.get("file") is not None
                )
            line = next(
                (
                    finding.get(key)
                    for key in ("line", "use_line", "bind_line", "guard_read_line")
                    if finding.get(key) is not None
                ),
                None,
            )
            rule = next(
                (
                    finding.get(key)
                    for key in ("rule_id", "id", "code", "detector_id", "rule", "class")
                    if finding.get(key) is not None
                ),
                None,
            )
            return file_name, line, rule

        for directory in check_directories():
            target = directory / "fixtures" if (directory / "fixtures").is_dir() else directory
            command = [sys.executable, "-B", str(directory / "check.py"), str(target)]
            public_environment = os.environ.copy()
            public_environment["PYTHONHASHSEED"] = "0"
            public = subprocess.run(
                command,
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
                env=public_environment,
            )
            internal_environment = public_environment.copy()
            internal_environment["OPENWATCH_INTERNAL_SELFTEST"] = "1"
            internal = subprocess.run(
                command,
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
                env=internal_environment,
            )
            with self.subTest(check=directory.name):
                self.assertEqual(public.returncode, internal.returncode)
                public_findings = wording.findings_in(json.loads(public.stdout))
                internal_findings = wording.findings_in(json.loads(internal.stdout))
                self.assertEqual(len(public_findings), len(internal_findings))
                self.assertCountEqual(
                    [identity(finding) for finding in public_findings],
                    [identity(finding) for finding in internal_findings],
                )

    def test_sentence_preserves_versions_file_names_and_later_sentences(self) -> None:
        message = (
            "Compiler 0.8.30 is selected in foundry.toml. "
            "The later sentence explains why that version matters."
        )
        self.assertEqual(wording._sentence(message), message)

    def test_mixed_checks_choose_basis_per_rule(self) -> None:
        self.assertEqual(
            wording.basis_for("envor-silent-fallback-audit", {"code": "ENVOR_BENIGN_DEFAULT"}),
            wording.TEXT_PATTERN_BASIS,
        )
        self.assertEqual(
            wording.basis_for(
                "constant-read-site-checked-semantics-audit",
                {"status": "OVERFLOWING_CONSTANT_READ_IN_CHECKED_AND_UNCHECKED_CONTEXTS"},
            ),
            wording.TEXT_PATTERN_BASIS,
        )
        self.assertEqual(
            wording.basis_for(
                "solc-tstore-sstore-collision-audit",
                {"rule": "solc-tstore-sstore-cache-key-collision"},
            ),
            wording.VERSION_MATCH_BASIS,
        )
        self.assertEqual(
            wording.basis_for(
                "solc-tstore-sstore-collision-audit",
                {"rule": "partial-tstore-sstore-collision-risk"},
            ),
            wording.TEXT_PATTERN_BASIS,
        )

    def test_human_findings_use_the_shared_review_sentence(self) -> None:
        rating_label = re.compile(r"(?:^|[\s:\[])\b(?:critical|high|medium|low|info)\b", re.I)
        for directory in check_directories():
            check_path = directory / "check.py"
            if "--human" not in check_path.read_text(encoding="utf-8"):
                continue
            target = directory / "fixtures" if (directory / "fixtures").is_dir() else directory
            completed = subprocess.run(
                [sys.executable, "-B", str(check_path), str(target), "--human"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            with self.subTest(check=directory.name):
                self.assertNotRegex(completed.stdout, rating_label)
                json_result = subprocess.run(
                    [sys.executable, "-B", str(check_path), str(target)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                findings = wording.findings_in(json.loads(json_result.stdout))
                self.assertEqual(completed.stdout.count(": review: "), len(findings))
                self.assertEqual(completed.stdout.count(" · "), len(findings))

    def test_runner_collects_per_file_error_reasons(self) -> None:
        document = {
            "status": "partial",
            "findings": [],
            "files": [
                {"path": "One.sol", "error": "could not decode One.sol"},
                {"path": "Two.sol", "errors": ["first reason", "second reason"]},
                {
                    "path": "Three.sol",
                    "error": {"name": "ParseError", "message": "could not decode Three.sol"},
                },
            ],
        }

        self.assertEqual(
            run_all.document_errors(document, "partial", "error"),
            [
                "could not decode One.sol",
                "first reason",
                "second reason",
                "could not decode Three.sol",
            ],
        )

    def test_runner_preserves_the_supplied_target_text(self) -> None:
        stdout = io.StringIO()
        with mock.patch.object(run_all, "check_directories", return_value=[]):
            with contextlib.redirect_stdout(stdout):
                return_code = run_all.main(["./contracts"])

        self.assertEqual(return_code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["target"], "./contracts")

    def test_slither_error_paths_are_not_absolute(self) -> None:
        names = (
            "access-control-missing-detector",
            "erc4626-rate-as-oracle-audit",
            "erc4626-vault-inflation-audit",
            "guarded-delegatecall-discriminator",
            "oracle-quorum-and-collateral-depth-audit",
            "token-moves-pair-balance-then-sync-audit",
            "zero-state-branch-full-balance-payout-audit",
        )
        with tempfile.TemporaryDirectory() as workdir:
            for name in names:
                completed = subprocess.run(
                    [sys.executable, "-B", str(CHECKS / name / "check.py"), "missing-target"],
                    cwd=workdir,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(check=name):
                    report = json.loads(completed.stdout)
                    self.assertTrue(report["errors"])
                    self.assertNotIn(
                        str(Path(workdir).resolve()), json.dumps(report["errors"])
                    )

    def test_runner_lists_every_check(self) -> None:
        target = CHECKS / "uniswap-v4-hook-audit" / "fixtures"
        with tempfile.TemporaryDirectory() as workdir:
            completed = subprocess.run(
                [sys.executable, "-B", str(CHECKS / "run_all.py"), str(target)],
                cwd=workdir,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        report = json.loads(completed.stdout)
        self.assertEqual(report["schema"], "openwatch.sweep.v1")
        self.assertEqual(len(report["checks"]), len(check_directories()))
        self.assertEqual(
            {item["name"] for item in report["checks"]},
            {directory.name for directory in check_directories()},
        )

    def test_runner_marks_every_empty_scan_as_error(self) -> None:
        with tempfile.TemporaryDirectory() as target, tempfile.TemporaryDirectory() as workdir:
            completed = subprocess.run(
                [sys.executable, "-B", str(CHECKS / "run_all.py"), target],
                cwd=workdir,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        report = json.loads(completed.stdout)
        self.assertEqual(len(report["checks"]), len(check_directories()))
        self.assertTrue(report["checks"])
        self.assertTrue(all(item["verdict"] == "error" for item in report["checks"]), report)

    def test_runner_summary_lists_every_empty_scan_as_error(self) -> None:
        with tempfile.TemporaryDirectory() as target, tempfile.TemporaryDirectory() as workdir:
            completed = subprocess.run(
                [sys.executable, "-B", str(CHECKS / "run_all.py"), "--summary", target],
                cwd=workdir,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        json.loads(completed.stdout)
        lines = completed.stderr.splitlines()
        self.assertEqual(len(lines), 69)
        self.assertTrue(lines[0].startswith("68 checks were started"), lines[0])
        self.assertTrue(all(line.startswith("error") for line in lines[1:]), lines)

    def test_every_documented_status_has_a_verdict(self) -> None:
        for directory in check_directories():
            readme = (directory / "README.md").read_text(encoding="utf-8")
            section = readme.split("## How to read the output", 1)[1].split("\n## ", 1)[0]
            with self.subTest(check=directory.name):
                self.assertIn("`review`", section)
                self.assertIn("`clean`", section)
                self.assertIn("`why`", section)
                self.assertIn("`basis`", section)
        self.assertTrue(all(value in {"clean", "review", "error"} for value in run_all.STATUS_VERDICTS.values()))
        self.assertEqual(run_all.verdict_for("UNKNOWN_STATUS"), "error")

    def test_every_emitted_literal_status_has_a_verdict(self) -> None:
        self.assertEqual(run_all.STATUS_VERDICTS, {"clean": "clean", "review": "review"})

    def test_runner_exits_two_when_a_check_crashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "crashing-check"
            directory.mkdir()
            (directory / "check.py").write_text(
                "import json\n"
                "print(json.dumps({'status': 'pass', 'findings': []}))\n"
                "raise RuntimeError('boom')\n",
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with mock.patch.object(run_all, "check_directories", return_value=[directory]):
                with contextlib.redirect_stdout(stdout):
                    return_code = run_all.main([tmp])

        report = json.loads(stdout.getvalue())
        self.assertEqual(return_code, 2)
        self.assertEqual(report["checks"][0]["status"], "error")
        self.assertEqual(report["checks"][0]["verdict"], "error")
        self.assertIn("RuntimeError: boom", report["checks"][0]["errors"][0])


if __name__ == "__main__":
    unittest.main()
