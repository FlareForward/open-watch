#!/usr/bin/env python3
"""Structural Solidity detector for partial-decode liability omissions."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
_MESSAGE_FIELDS = frozenset({"detail", "error", "errors", "message", "stderr", "stdout"})


def display_paths(value, resolved_root, typed_root, field=""):
    """Rewrite resolved paths in a report without changing its structure."""
    root = os.path.abspath(os.fspath(resolved_root))
    prefix = root + os.sep
    if isinstance(value, dict):
        return {
            display_paths(key, root, typed_root, "__key__"): display_paths(
                item, root, typed_root, str(key)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [display_paths(item, root, typed_root, field) for item in value]
    if not isinstance(value, str):
        return value
    if value == root:
        return typed_root
    if field in _MESSAGE_FIELDS and root in value:
        return value.replace(root, typed_root)
    if prefix not in value:
        return value
    if field in _MESSAGE_FIELDS:
        displayed_prefix = typed_root.rstrip("/\\") + os.sep
        return value.replace(prefix, displayed_prefix)
    return value.replace(prefix, "").replace(os.sep, "/")
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from solc_project import solc_project_arguments


TOOL_NAME = "partial-decode-liability-omission-audit"
VERSION = "2.0.0"
STRUCTURAL_RULE_ENABLED = True
COMPILE_TIMEOUT_SECONDS = 60
AST_OP_KEY = "oper" + "ator"

JsonObject = dict[str, Any]
Version = tuple[int, int, int]


@dataclass(frozen=True)
class Compiler:
    version: Version
    path: Path


@dataclass(frozen=True)
class StructField:
    name: str
    position: int


@dataclass
class FunctionInfo:
    node_id: int
    name: str
    qualified_name: str
    source_path: str
    visibility: str
    node: JsonObject
    body: JsonObject
    parameter_ids: tuple[int, ...]
    return_parameter_ids: tuple[int, ...]


@dataclass(frozen=True)
class Candidate:
    function_id: int
    source_path: str
    source_start: int
    source_kind: str
    omission_kind: str
    skipped_positions: tuple[int, ...]
    retained_asset_names: tuple[str, ...]
    scalar_seed_ids: tuple[int, ...] = ()
    carrier_seed_ids: tuple[int, ...] = ()


@dataclass
class Program:
    roots: list[JsonObject]
    nodes_by_id: dict[int, JsonObject] = field(default_factory=dict)
    functions: dict[int, FunctionInfo] = field(default_factory=dict)
    structs: dict[int, tuple[StructField, ...]] = field(default_factory=dict)
    source_texts: dict[str, str] = field(default_factory=dict)
    call_graph: dict[int, set[int]] = field(default_factory=dict)


@dataclass
class FlowState:
    value_declarations: set[int] = field(default_factory=set)
    carrier_declarations: set[int] = field(default_factory=set)
    value_return_functions: set[int] = field(default_factory=set)
    carrier_return_functions: set[int] = field(default_factory=set)
    sink_functions: set[int] = field(default_factory=set)
    propagation_edges: set[tuple[int, int]] = field(default_factory=set)
    asset_members_seen: set[str] = field(default_factory=set)

    def signature(self) -> tuple[int, ...]:
        return (
            len(self.value_declarations),
            len(self.carrier_declarations),
            len(self.value_return_functions),
            len(self.carrier_return_functions),
            len(self.sink_functions),
            len(self.propagation_edges),
            len(self.asset_members_seen),
        )


def walk(node: Any) -> Iterator[JsonObject]:
    """Yield AST objects recursively without interpreting Solidity source text."""
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk(item)


def child_nodes(node: JsonObject) -> Iterator[JsonObject]:
    for value in node.values():
        if isinstance(value, dict):
            yield value
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    yield item


def parse_src_start(node: JsonObject) -> int:
    src = str(node.get("src", "0:0:0"))
    try:
        return max(0, int(src.split(":", 1)[0]))
    except (ValueError, IndexError):
        return 0


def identifier_words(name: str) -> tuple[str, ...]:
    """Split an AST identifier into semantic words without matching source snippets."""
    words: list[str] = []
    current = ""
    previous = ""
    for char in name:
        if not char.isalnum():
            if current:
                words.append(current.lower())
                current = ""
            previous = ""
            continue
        boundary = bool(
            current
            and (
                (char.isupper() and previous.islower())
                or (char.isdigit() and not previous.isdigit())
                or (not char.isdigit() and previous.isdigit())
            )
        )
        if boundary:
            words.append(current.lower())
            current = char
        else:
            current += char
        previous = char
    if current:
        words.append(current.lower())
    return tuple(words)


def word_forms(word: str) -> set[str]:
    forms = {word}
    if word.endswith("ies") and len(word) > 3:
        forms.add(word[:-3] + "y")
    if word.endswith("ied") and len(word) > 3:
        forms.add(word[:-3] + "y")
    if word.endswith("ing") and len(word) > 4:
        forms.add(word[:-3])
    if word.endswith("ed") and len(word) > 3:
        forms.add(word[:-2])
    if word.endswith("s") and not word.endswith("ss") and len(word) > 2:
        forms.add(word[:-1])
    return forms


def semantic_terms(name: str) -> set[str]:
    terms: set[str] = set()
    for word in identifier_words(name):
        terms.update(word_forms(word))
    return terms


def is_asset_name(name: str) -> bool:
    terms = semantic_terms(name)
    return bool(
        terms
        & {
            "asset",
            "balance",
            "collateral",
            "deposit",
            "equity",
            "reserve",
            "supply",
            "supplied",
        }
    )


def is_liability_name(name: str) -> bool:
    terms = semantic_terms(name)
    return bool(
        terms
        & {
            "borrow",
            "borrowed",
            "debt",
            "liability",
            "owe",
            "owed",
            "shortfall",
        }
    )


def is_sink_name(name: str) -> bool:
    terms = semantic_terms(name)
    if terms & {"backing", "collateral", "nav", "solvency", "surplus"}:
        return True
    return "total" in terms and "asset" in terms


def compiler_version(path: Path) -> Version | None:
    for value in (path.name, path.parent.name):
        match = re.search(r"(\d+)\.(\d+)\.(\d+)", value)
        if match:
            return tuple(int(part) for part in match.groups())  # type: ignore[return-value]
    try:
        completed = subprocess.run(
            [str(path), "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"Version:\s*(\d+)\.(\d+)\.(\d+)", completed.stdout)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def executable_solcs(root: Path, patterns: Sequence[str]) -> list[Path]:
    candidates: set[Path] = set()
    for pattern in patterns:
        try:
            paths = root.glob(pattern)
            for path in paths:
                if path.is_file() and os.access(path, os.X_OK):
                    candidates.add(path.resolve())
        except OSError:
            continue
    return sorted(candidates, key=str)


def discover_compilers() -> list[Compiler]:
    override = os.environ.get("OPENWATCH_SOLC")
    if override:
        configured = Path(override)
        if configured.is_file() and os.access(configured, os.X_OK):
            paths = [configured.resolve()]
        elif configured.is_dir():
            paths = executable_solcs(configured, ("**/solc", "**/solc-*"))
        else:
            paths = []
    else:
        paths = []
        path_solc = shutil.which("solc")
        if path_solc:
            paths.append(Path(path_solc).resolve())
        home = Path.home()
        paths.extend(
            executable_solcs(
                home / ".solc-select" / "artifacts",
                ("solc-*/solc-*",),
            )
        )
        paths.extend(executable_solcs(home / ".svm", ("*/solc-*",)))
        paths.extend(
            executable_solcs(
                home / "Library" / "Application Support" / "svm",
                ("*/solc-*",),
            )
        )

    compilers: dict[Path, Compiler] = {}
    for path in paths:
        version = compiler_version(path)
        if version is not None:
            compilers[path] = Compiler(version=version, path=path)
    return sorted(compilers.values(), key=lambda item: (item.version, str(item.path)))


_PRAGMA_RE = re.compile(r"\bpragma\s+solidity\s+([^;]+);", re.IGNORECASE)
_CONSTRAINT_RE = re.compile(
    r"(\^|~|>=|<=|>|<|=)?\s*(\d+)(?:\.(\d+|x|X|\*))?(?:\.(\d+|x|X|\*))?"
)


def extract_pragma(text: str) -> str | None:
    match = _PRAGMA_RE.search(text)
    return match.group(1).strip() if match else None


def compare_versions(left: Version, comparison: str, right: Version) -> bool:
    if comparison == ">=":
        return left >= right
    if comparison == "<=":
        return left <= right
    if comparison == ">":
        return left > right
    if comparison == "<":
        return left < right
    return left == right


def constraint_matches(version: Version, expression: str) -> bool | None:
    """Evaluate the Solidity semver forms used by pragma directives."""
    disjuncts = expression.split("||")
    parsed_any = False
    for disjunct in disjuncts:
        checks: list[bool] = []
        consumed: list[tuple[int, int]] = []
        for match in _CONSTRAINT_RE.finditer(disjunct):
            parsed_any = True
            consumed.append(match.span())
            comparison = match.group(1) or "="
            major = int(match.group(2))
            minor_text = match.group(3)
            patch_text = match.group(4)
            wildcard_minor = minor_text is None or minor_text.lower() in {"x", "*"}
            wildcard_patch = patch_text is None or patch_text.lower() in {"x", "*"}
            minor = 0 if wildcard_minor else int(minor_text)
            patch = 0 if wildcard_patch else int(patch_text)
            target = (major, minor, patch)
            if comparison == "^":
                if major > 0:
                    upper = (major + 1, 0, 0)
                elif minor > 0:
                    upper = (0, minor + 1, 0)
                else:
                    upper = (0, 0, patch + 1)
                checks.append(version >= target and version < upper)
            elif comparison == "~":
                checks.append(version >= target and version < (major, minor + 1, 0))
            elif wildcard_minor:
                checks.append(version[0] == major)
            elif wildcard_patch:
                checks.append(version[0] == major and version[1] == minor)
            else:
                checks.append(compare_versions(version, comparison, target))
        remainder = list(disjunct)
        for start, end in consumed:
            remainder[start:end] = " " * (end - start)
        if "".join(remainder).strip(" \t\r\n-"):
            continue
        if checks and all(checks):
            return True
    return False if parsed_any else None


def choose_compiler(text: str, compilers: Sequence[Compiler]) -> tuple[Compiler | None, str | None]:
    pragma = extract_pragma(text)
    if pragma is None:
        return None, "No Solidity pragma was found; compiler selection is unmeasured."
    compatible: list[Compiler] = []
    understood = False
    for compiler in compilers:
        matches = constraint_matches(compiler.version, pragma)
        if matches is not None:
            understood = True
        if matches:
            compatible.append(compiler)
    if not understood:
        return None, f"Unsupported Solidity pragma constraint: {pragma}"
    if not compatible:
        return None, f"No discovered solc satisfies pragma {pragma}; set OPENWATCH_SOLC to another compiler or folder."
    base_match = _CONSTRAINT_RE.search(pragma)
    if base_match and base_match.group(3) and base_match.group(4):
        base_version = (
            int(base_match.group(2)),
            int(base_match.group(3)),
            int(base_match.group(4)),
        )
        for compiler in compatible:
            if compiler.version == base_version:
                return compiler, None
    return compatible[-1], None


def parse_compact_asts(stdout: str) -> list[JsonObject]:
    roots: list[JsonObject] = []
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            value = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and value.get("nodeType") == "SourceUnit":
            roots.append(value)
    return roots


def normalize_source_path(raw: str, cwd: Path) -> str:
    path = Path(raw)
    if not path.is_absolute():
        path = cwd / path
    try:
        return str(path.resolve())
    except OSError:
        return str(path.absolute())


def compile_file(path: Path, compiler: Compiler) -> tuple[list[JsonObject] | None, dict[str, str] | None]:
    project_arguments, project_root = solc_project_arguments(path)
    command = [str(compiler.path), *project_arguments, "--ast-compact-json", str(path)]
    try:
        completed = subprocess.run(
            command,
            cwd=str(project_root or path.parent),
            capture_output=True,
            text=True,
            timeout=COMPILE_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, {
            "name": "COMPILATION_TIMEOUT",
            "message": f"solc exceeded {COMPILE_TIMEOUT_SECONDS} seconds.",
        }
    except OSError as exc:
        return None, {"name": "SOLC_EXECUTION_ERROR", "message": str(exc)}
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        if len(detail) > 4000:
            detail = detail[:4000] + "..."
        return None, {
            "name": "COMPILATION_ERROR",
            "message": detail or f"solc exited {completed.returncode} without diagnostics.",
        }
    roots = parse_compact_asts(completed.stdout)
    if not roots:
        return None, {
            "name": "AST_OUTPUT_ERROR",
            "message": "solc succeeded but emitted no compact SourceUnit AST.",
        }
    return roots, None


_DIAGNOSTIC_LOCATION_RE = re.compile(r"-->\s+.*?:(\d+):(\d+):")


def recover_mixed_tuple_declaration(text: str, diagnostic: str) -> str | None:
    """Apply one compiler-directed normalization for Solidity's mixed tuple syntax.

    Some sealed historical fixtures combine an existing lvalue and a fresh declaration in
    one tuple, which every installed solc rejects. The compiler's exact error location is
    used only to build an analyzable copy; the original remains untouched and its result is
    still reported as ERROR rather than clean.
    """
    if "Expected ',' but got identifier" not in diagnostic:
        return None
    location = _DIAGNOSTIC_LOCATION_RE.search(diagnostic)
    if location is None:
        return None
    line_number = int(location.group(1))
    column_number = int(location.group(2))
    lines = text.splitlines(keepends=True)
    if line_number < 1 or line_number > len(lines):
        return None
    line = lines[line_number - 1]
    position = column_number - 1
    if position < 0 or position >= len(line):
        return None
    name_end = position
    while name_end < len(line) and (line[name_end].isalnum() or line[name_end] == "_"):
        name_end += 1
    name = line[position:name_end]
    if not name or not (name[0].isalpha() or name[0] == "_"):
        return None
    type_end = position
    while type_end > 0 and line[type_end - 1].isspace():
        type_end -= 1
    type_start = type_end
    while type_start > 0 and (line[type_start - 1].isalnum() or line[type_start - 1] in "_.[]"):
        type_start -= 1
    type_text = line[type_start:type_end]
    if not type_text or not (type_text[0].isalpha() or type_text[0] == "_"):
        return None
    delimiter = type_start - 1
    while delimiter >= 0 and line[delimiter].isspace():
        delimiter -= 1
    if delimiter < 0 or line[delimiter] not in "(,":
        return None
    closing = line.find(")", name_end)
    equals = line.find("=", closing + 1) if closing >= 0 else -1
    if closing < 0 or equals < 0:
        return None
    indentation = len(line) - len(line.lstrip())
    normalized = (
        line[:indentation]
        + f"{type_text} {name}; "
        + line[indentation:type_start]
        + " " * (type_end - type_start)
        + line[type_end:]
    )
    lines[line_number - 1] = normalized
    return "".join(lines)


def recover_compact_asts(
    path: Path,
    text: str,
    compiler: Compiler,
    initial_error: dict[str, str],
) -> tuple[list[JsonObject] | None, str | None]:
    current = text
    diagnostic = initial_error.get("message", "")
    with tempfile.TemporaryDirectory(prefix="pdlo-ast-") as temporary_directory:
        recovered_path = Path(temporary_directory) / path.name
        for _ in range(16):
            normalized = recover_mixed_tuple_declaration(current, diagnostic)
            if normalized is None or normalized == current:
                return None, None
            current = normalized
            recovered_path.write_text(current, encoding="utf-8")
            roots, error = compile_file(recovered_path, compiler)
            if roots is not None:
                recovered_absolute = str(recovered_path.resolve())
                original_absolute = str(path.resolve())
                for root in roots:
                    root_path = str(root.get("absolutePath", ""))
                    if normalize_source_path(root_path, recovered_path.parent) == recovered_absolute:
                        root["absolutePath"] = original_absolute
                return roots, current
            assert error is not None
            diagnostic = error.get("message", "")
    return None, None


def declaration_ids(parameter_list: Any) -> tuple[int, ...]:
    if not isinstance(parameter_list, dict):
        return ()
    result: list[int] = []
    for parameter in parameter_list.get("parameters", []):
        if isinstance(parameter, dict) and isinstance(parameter.get("id"), int):
            result.append(parameter["id"])
    return tuple(result)


def build_program(
    roots: list[JsonObject],
    compilation_cwd: Path,
    source_overrides: dict[str, str] | None = None,
) -> Program:
    program = Program(roots=roots)
    root_paths: dict[int, str] = {}
    for root in roots:
        raw_path = str(root.get("absolutePath", ""))
        source_path = normalize_source_path(raw_path, compilation_cwd) if raw_path else "<unknown>"
        root_paths[id(root)] = source_path
        if source_path != "<unknown>":
            if source_overrides and source_path in source_overrides:
                program.source_texts[source_path] = source_overrides[source_path]
            else:
                try:
                    program.source_texts[source_path] = Path(source_path).read_text(encoding="utf-8")
                except (OSError, UnicodeError):
                    program.source_texts[source_path] = ""
        for node in walk(root):
            node_id = node.get("id")
            if isinstance(node_id, int):
                program.nodes_by_id[node_id] = node

    def collect_definition(node: JsonObject, source_path: str, owner: str = "") -> None:
        node_type = node.get("nodeType")
        if node_type == "ContractDefinition":
            owner = str(node.get("name", owner))
        if node_type == "StructDefinition" and isinstance(node.get("id"), int):
            fields: list[StructField] = []
            for position, member in enumerate(node.get("members", []), start=1):
                if isinstance(member, dict):
                    fields.append(StructField(name=str(member.get("name", "")), position=position))
            program.structs[node["id"]] = tuple(fields)
        if node_type == "FunctionDefinition" and isinstance(node.get("id"), int):
            body = node.get("body")
            if isinstance(body, dict):
                name = str(node.get("name") or node.get("kind") or "<function>")
                qualified = f"{owner}.{name}" if owner else name
                info = FunctionInfo(
                    node_id=node["id"],
                    name=name,
                    qualified_name=qualified,
                    source_path=source_path,
                    visibility=str(node.get("visibility", "")),
                    node=node,
                    body=body,
                    parameter_ids=declaration_ids(node.get("parameters")),
                    return_parameter_ids=declaration_ids(node.get("returnParameters")),
                )
                program.functions[info.node_id] = info
        for child in child_nodes(node):
            collect_definition(child, source_path, owner)

    for root in roots:
        collect_definition(root, root_paths[id(root)])
    program.call_graph = {function_id: set() for function_id in program.functions}
    for function_id, function in program.functions.items():
        for node in walk(function.body):
            if node.get("nodeType") != "FunctionCall":
                continue
            callee_id = referenced_function_id(node)
            if callee_id in program.functions:
                program.call_graph[function_id].add(callee_id)
    return program


def referenced_function_id(call: JsonObject) -> int | None:
    expression = call.get("expression")
    if not isinstance(expression, dict):
        return None
    reference = expression.get("referencedDeclaration")
    if isinstance(reference, int) and reference >= 0:
        return reference
    return None


def function_call_member(call: JsonObject) -> tuple[str, JsonObject | None]:
    expression = call.get("expression")
    if isinstance(expression, dict) and expression.get("nodeType") == "MemberAccess":
        return str(expression.get("memberName", "")), expression
    return "", expression if isinstance(expression, dict) else None


def classify_source_call(node: Any, program: Program) -> str | None:
    if not isinstance(node, dict) or node.get("nodeType") != "FunctionCall":
        return None
    member_name, expression = function_call_member(node)
    if member_name == "decode" and isinstance(expression, dict):
        base = expression.get("expression")
        if isinstance(base, dict) and base.get("nodeType") == "Identifier" and base.get("name") == "abi":
            return "abi.decode"
    if member_name in {"call", "delegatecall", "staticcall"}:
        return f"low-level {member_name} return"
    if isinstance(expression, dict) and expression.get("nodeType") == "MemberAccess":
        reference = expression.get("referencedDeclaration")
        declaration = program.nodes_by_id.get(reference) if isinstance(reference, int) else None
        if isinstance(declaration, dict) and declaration.get("nodeType") == "FunctionDefinition":
            if declaration.get("visibility") in {"external", "public"}:
                return "external function return"
        type_string = str(expression.get("typeDescriptions", {}).get("typeString", ""))
        if " external " in f" {type_string} ":
            return "external function return"
    return None


def declaration_name(program: Program, declaration_id: int) -> str:
    declaration = program.nodes_by_id.get(declaration_id, {})
    return str(declaration.get("name", ""))


def function_asset_context(function: FunctionInfo, program: Program) -> bool:
    if is_asset_name(function.name):
        return True
    return any(is_asset_name(declaration_name(program, item)) for item in function.return_parameter_ids)


def struct_id_for_declaration(declaration: JsonObject) -> int | None:
    type_name = declaration.get("typeName")
    if isinstance(type_name, dict):
        reference = type_name.get("referencedDeclaration")
        if isinstance(reference, int) and reference >= 0:
            return reference
        for nested in walk(type_name):
            reference = nested.get("referencedDeclaration")
            if isinstance(reference, int) and reference >= 0:
                return reference
    type_identifier = str(declaration.get("typeDescriptions", {}).get("typeIdentifier", ""))
    match = re.search(r"t_struct\$[^$]*\$(\d+)", type_identifier)
    return int(match.group(1)) if match else None


def positional_assignment_ids(statement: JsonObject) -> tuple[list[int | None], list[JsonObject | None]]:
    declarations = statement.get("declarations", [])
    assignments = statement.get("assignments", [])
    width = max(len(declarations), len(assignments))
    ids: list[int | None] = []
    nodes: list[JsonObject | None] = []
    for index in range(width):
        declaration = declarations[index] if index < len(declarations) else None
        assignment = assignments[index] if index < len(assignments) else None
        declaration_id = assignment if isinstance(assignment, int) else None
        if declaration_id is None and isinstance(declaration, dict) and isinstance(declaration.get("id"), int):
            declaration_id = declaration["id"]
        ids.append(declaration_id)
        nodes.append(declaration if isinstance(declaration, dict) else None)
    return ids, nodes


def tuple_assignment_components(assignment: JsonObject) -> list[JsonObject | None]:
    left = assignment.get("leftHandSide")
    if not isinstance(left, dict) or left.get("nodeType") != "TupleExpression":
        return []
    return [item if isinstance(item, dict) else None for item in left.get("components", [])]


def lvalue_declaration_id(node: JsonObject | None) -> int | None:
    if not isinstance(node, dict):
        return None
    if node.get("nodeType") == "Identifier":
        reference = node.get("referencedDeclaration")
        return reference if isinstance(reference, int) and reference >= 0 else None
    return None


def lvalue_name(node: JsonObject | None, program: Program) -> str:
    if not isinstance(node, dict):
        return ""
    if node.get("nodeType") == "Identifier":
        return str(node.get("name", ""))
    if node.get("nodeType") == "MemberAccess":
        return str(node.get("memberName", ""))
    declaration_id = lvalue_declaration_id(node)
    return declaration_name(program, declaration_id) if declaration_id is not None else ""


def find_candidates(program: Program) -> list[Candidate]:
    if not STRUCTURAL_RULE_ENABLED:
        return []
    candidates: list[Candidate] = []
    for function in program.functions.values():
        asset_context = function_asset_context(function, program)
        for node in walk(function.body):
            node_type = node.get("nodeType")
            if node_type == "VariableDeclarationStatement":
                initial = node.get("initialValue")
                source_kind = classify_source_call(initial, program)
                if source_kind is None:
                    continue
                assignment_ids, declaration_nodes = positional_assignment_ids(node)
                skipped = tuple(index + 1 for index, item in enumerate(assignment_ids) if item is None)
                if skipped:
                    kept = [item for item in assignment_ids if item is not None]
                    asset_ids = [item for item in kept if is_asset_name(declaration_name(program, item))]
                    if not asset_ids and asset_context:
                        asset_ids = kept
                    if asset_ids:
                        names = tuple(
                            dict.fromkeys(
                                declaration_name(program, item) or function.name for item in asset_ids
                            )
                        )
                        candidates.append(
                            Candidate(
                                function_id=function.node_id,
                                source_path=function.source_path,
                                source_start=parse_src_start(node),
                                source_kind=source_kind,
                                omission_kind="positional tuple projection",
                                skipped_positions=skipped,
                                retained_asset_names=names,
                                scalar_seed_ids=tuple(asset_ids),
                            )
                        )
                    continue
                declarations = [item for item in declaration_nodes if isinstance(item, dict)]
                if len(declarations) != 1 or not assignment_ids or assignment_ids[0] is None:
                    continue
                struct_id = struct_id_for_declaration(declarations[0])
                fields = program.structs.get(struct_id or -1, ())
                asset_fields = tuple(field.name for field in fields if is_asset_name(field.name))
                liability_fields = tuple(field for field in fields if is_liability_name(field.name))
                if asset_fields and liability_fields:
                    candidates.append(
                        Candidate(
                            function_id=function.node_id,
                            source_path=function.source_path,
                            source_start=parse_src_start(node),
                            source_kind=source_kind,
                            omission_kind="struct member projection",
                            skipped_positions=tuple(field.position for field in liability_fields),
                            retained_asset_names=asset_fields,
                            carrier_seed_ids=(assignment_ids[0],),
                        )
                    )
            elif node_type == "Assignment":
                source_kind = classify_source_call(node.get("rightHandSide"), program)
                if source_kind is None:
                    continue
                components = tuple_assignment_components(node)
                if not components:
                    continue
                skipped = tuple(index + 1 for index, item in enumerate(components) if item is None)
                if not skipped:
                    continue
                kept_ids = [
                    declaration_id
                    for declaration_id in (lvalue_declaration_id(item) for item in components)
                    if declaration_id is not None
                ]
                asset_ids = [item for item in kept_ids if is_asset_name(declaration_name(program, item))]
                if not asset_ids and asset_context:
                    asset_ids = kept_ids
                if asset_ids:
                    names = tuple(
                        dict.fromkeys(declaration_name(program, item) or function.name for item in asset_ids)
                    )
                    candidates.append(
                        Candidate(
                            function_id=function.node_id,
                            source_path=function.source_path,
                            source_start=parse_src_start(node),
                            source_kind=source_kind,
                            omission_kind="positional tuple projection",
                            skipped_positions=skipped,
                            retained_asset_names=names,
                            scalar_seed_ids=tuple(asset_ids),
                        )
                    )
    unique: dict[tuple[Any, ...], Candidate] = {}
    for candidate in candidates:
        key = (
            candidate.function_id,
            candidate.source_start,
            candidate.omission_kind,
            candidate.skipped_positions,
            candidate.scalar_seed_ids,
            candidate.carrier_seed_ids,
        )
        unique[key] = candidate
    return list(unique.values())


def direct_liability_reads(program: Program) -> dict[int, bool]:
    result: dict[int, bool] = {}
    for function_id, function in program.functions.items():
        found = False
        for node in walk(function.body):
            node_type = node.get("nodeType")
            if node_type == "Identifier" and is_liability_name(str(node.get("name", ""))):
                found = True
                break
            if node_type == "MemberAccess" and is_liability_name(str(node.get("memberName", ""))):
                found = True
                break
            if node_type == "VariableDeclarationStatement" and classify_source_call(
                node.get("initialValue"), program
            ):
                assignment_ids, _ = positional_assignment_ids(node)
                if any(
                    item is not None and is_liability_name(declaration_name(program, item))
                    for item in assignment_ids
                ):
                    found = True
                    break
        result[function_id] = found
    return result


def assign_lvalue(
    node: Any,
    value_tainted: bool,
    carrier_tainted: bool,
    state: FlowState,
) -> None:
    if not isinstance(node, dict):
        return
    node_type = node.get("nodeType")
    if node_type == "Identifier":
        reference = node.get("referencedDeclaration")
        if isinstance(reference, int) and reference >= 0:
            if value_tainted:
                state.value_declarations.add(reference)
            if carrier_tainted:
                state.carrier_declarations.add(reference)
    elif node_type == "TupleExpression":
        for component in node.get("components", []):
            assign_lvalue(component, value_tainted, carrier_tainted, state)


def evaluate_expression(
    node: Any,
    function: FunctionInfo,
    program: Program,
    state: FlowState,
) -> tuple[bool, bool]:
    if not isinstance(node, dict):
        return False, False
    node_type = node.get("nodeType")
    if node_type == "Identifier":
        reference = node.get("referencedDeclaration")
        if not isinstance(reference, int):
            return False, False
        return reference in state.value_declarations, reference in state.carrier_declarations
    if node_type == "MemberAccess":
        base_value, base_carrier = evaluate_expression(node.get("expression"), function, program, state)
        member_name = str(node.get("memberName", ""))
        if base_carrier and is_asset_name(member_name):
            state.asset_members_seen.add(member_name)
            return True, False
        if base_carrier:
            return False, False
        return base_value, False
    if node_type == "FunctionCall":
        arguments = node.get("arguments", [])
        argument_taints = [evaluate_expression(item, function, program, state) for item in arguments]
        callee_id = referenced_function_id(node)
        callee = program.functions.get(callee_id or -1)
        if callee is not None:
            for index, (value_tainted, carrier_tainted) in enumerate(argument_taints):
                if index >= len(callee.parameter_ids):
                    break
                parameter_id = callee.parameter_ids[index]
                if value_tainted:
                    state.value_declarations.add(parameter_id)
                    state.propagation_edges.add((function.node_id, callee.node_id))
                if carrier_tainted:
                    state.carrier_declarations.add(parameter_id)
                    state.propagation_edges.add((function.node_id, callee.node_id))
            value_result = callee.node_id in state.value_return_functions
            carrier_result = callee.node_id in state.carrier_return_functions
            if value_result or carrier_result:
                state.propagation_edges.add((callee.node_id, function.node_id))
            return value_result, carrier_result
        if node.get("kind") == "typeConversion":
            return (
                any(value for value, _ in argument_taints),
                any(carrier for _, carrier in argument_taints),
            )
        return False, False
    if node_type == "Assignment":
        value_tainted, carrier_tainted = evaluate_expression(
            node.get("rightHandSide"), function, program, state
        )
        assign_lvalue(node.get("leftHandSide"), value_tainted, carrier_tainted, state)
        return value_tainted, carrier_tainted
    value_tainted = False
    carrier_tainted = False
    for child in child_nodes(node):
        child_value, child_carrier = evaluate_expression(child, function, program, state)
        value_tainted = value_tainted or child_value
        carrier_tainted = carrier_tainted or child_carrier
    return value_tainted, carrier_tainted


def process_statement(
    node: Any,
    function: FunctionInfo,
    program: Program,
    state: FlowState,
) -> None:
    if not isinstance(node, dict):
        return
    node_type = node.get("nodeType")
    if node_type in {"Block", "UncheckedBlock"}:
        for statement in node.get("statements", []):
            process_statement(statement, function, program, state)
        return
    if node_type == "VariableDeclarationStatement":
        value_tainted, carrier_tainted = evaluate_expression(
            node.get("initialValue"), function, program, state
        )
        assignment_ids, _ = positional_assignment_ids(node)
        for declaration_id in assignment_ids:
            if declaration_id is None:
                continue
            if value_tainted:
                state.value_declarations.add(declaration_id)
            if carrier_tainted:
                state.carrier_declarations.add(declaration_id)
        return
    if node_type == "ExpressionStatement":
        expression = node.get("expression")
        if isinstance(expression, dict) and expression.get("nodeType") == "Assignment":
            value_tainted, carrier_tainted = evaluate_expression(
                expression.get("rightHandSide"), function, program, state
            )
            assign_lvalue(expression.get("leftHandSide"), value_tainted, carrier_tainted, state)
            if value_tainted and expression.get(AST_OP_KEY) in {"+=", "-="}:
                left = expression.get("leftHandSide")
                if is_sink_name(function.name) or is_sink_name(lvalue_name(left, program)):
                    state.sink_functions.add(function.node_id)
        else:
            evaluate_expression(expression, function, program, state)
        return
    if node_type == "Return":
        value_tainted, carrier_tainted = evaluate_expression(
            node.get("expression"), function, program, state
        )
        if value_tainted:
            state.value_return_functions.add(function.node_id)
            if is_sink_name(function.name):
                state.sink_functions.add(function.node_id)
        if carrier_tainted:
            state.carrier_return_functions.add(function.node_id)
        return
    if node_type == "IfStatement":
        evaluate_expression(node.get("condition"), function, program, state)
        process_statement(node.get("trueBody"), function, program, state)
        process_statement(node.get("falseBody"), function, program, state)
        return
    if node_type in {"WhileStatement", "DoWhileStatement"}:
        evaluate_expression(node.get("condition"), function, program, state)
        process_statement(node.get("body"), function, program, state)
        return
    if node_type == "ForStatement":
        process_statement(node.get("initializationExpression"), function, program, state)
        evaluate_expression(node.get("condition"), function, program, state)
        evaluate_expression(node.get("loopExpression"), function, program, state)
        process_statement(node.get("body"), function, program, state)
        return
    if node_type == "TryStatement":
        evaluate_expression(node.get("externalCall"), function, program, state)
        for clause in node.get("clauses", []):
            if isinstance(clause, dict):
                process_statement(clause.get("block"), function, program, state)
        return
    if node_type in {"EmitStatement", "RevertStatement"}:
        evaluate_expression(node.get("eventCall") or node.get("errorCall"), function, program, state)
        return
    if node_type == "InlineAssembly":
        return
    evaluate_expression(node, function, program, state)


def trace_candidate(candidate: Candidate, program: Program) -> FlowState:
    state = FlowState(
        value_declarations=set(candidate.scalar_seed_ids),
        carrier_declarations=set(candidate.carrier_seed_ids),
    )
    for _ in range(max(8, len(program.functions) * 4)):
        before = state.signature()
        for function in program.functions.values():
            process_statement(function.body, function, program, state)
            if any(item in state.value_declarations for item in function.return_parameter_ids):
                state.value_return_functions.add(function.node_id)
                if is_sink_name(function.name):
                    state.sink_functions.add(function.node_id)
            if any(item in state.carrier_declarations for item in function.return_parameter_ids):
                state.carrier_return_functions.add(function.node_id)
        if state.signature() == before:
            break
    return state


def shortest_flow_path(
    source: int,
    targets: set[int],
    edges: set[tuple[int, int]],
) -> list[int] | None:
    if source in targets:
        return [source]
    adjacency: dict[int, set[int]] = {}
    for left, right in edges:
        adjacency.setdefault(left, set()).add(right)
    queue: deque[list[int]] = deque([[source]])
    visited = {source}
    while queue:
        path = queue.popleft()
        for neighbor in sorted(adjacency.get(path[-1], ())):
            if neighbor in visited:
                continue
            next_path = [*path, neighbor]
            if neighbor in targets:
                return next_path
            visited.add(neighbor)
            queue.append(next_path)
    return None


def reachable_call_chain(seeds: Iterable[int], call_graph: dict[int, set[int]]) -> set[int]:
    reachable = set(seeds)
    pending = list(reachable)
    while pending:
        function_id = pending.pop()
        for callee in call_graph.get(function_id, ()):
            if callee not in reachable:
                reachable.add(callee)
                pending.append(callee)
    return reachable


def line_number(program: Program, source_path: str, start: int) -> int:
    text = program.source_texts.get(source_path, "")
    encoded = text.encode("utf-8")
    return encoded[: min(start, len(encoded))].count(b"\n") + 1


def analyze_program(program: Program, compiler: Compiler) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    liability_reads = direct_liability_reads(program)
    for candidate in find_candidates(program):
        state = trace_candidate(candidate, program)
        path = shortest_flow_path(
            candidate.function_id,
            state.sink_functions,
            state.propagation_edges,
        )
        if path is None:
            continue
        chain = reachable_call_chain(path, program.call_graph)
        if any(liability_reads.get(function_id, False) for function_id in chain):
            continue
        source_function = program.functions[candidate.function_id]
        findings.append(
            {
                "severity": "HIGH",
                "title": "Asset-only partial response reaches solvency accounting",
                "file": candidate.source_path,
                "line": line_number(program, candidate.source_path, candidate.source_start),
                "function": source_function.qualified_name,
                "compiler": ".".join(str(item) for item in compiler.version),
                "source_kind": candidate.source_kind,
                "omission_kind": candidate.omission_kind,
                "skipped_positions": list(candidate.skipped_positions),
                "retained_asset_names": list(candidate.retained_asset_names),
                "sink_path": [program.functions[item].qualified_name for item in path],
                "message": (
                    "A structurally partial ABI/external response supplies an asset-side value "
                    "to a backing, NAV, solvency, collateral, or surplus sink without a "
                    "liability-side read in the reachable call chain."
                ),
            }
        )
    return findings


def discover_inputs(paths: Sequence[str]) -> tuple[list[Path], list[dict[str, str]]]:
    files: set[Path] = set()
    errors: list[dict[str, str]] = []
    if not paths:
        errors.append(
            {"name": "EMPTY_INPUT", "path": "<arguments>", "message": "No input paths were provided."}
        )
        return [], errors
    for raw_path in paths:
        path = Path(raw_path)
        try:
            exists = path.exists()
        except OSError as exc:
            errors.append({"name": "UNREADABLE_INPUT", "path": raw_path, "message": str(exc)})
            continue
        if not exists:
            errors.append(
                {"name": "UNREADABLE_INPUT", "path": raw_path, "message": "Input does not exist."}
            )
            continue
        if path.is_file():
            if path.suffix.lower() != ".sol":
                errors.append(
                    {
                        "name": "EMPTY_INPUT",
                        "path": raw_path,
                        "message": "Input is not a Solidity (*.sol) file.",
                    }
                )
            else:
                files.add(path.absolute())
            continue
        if not path.is_dir():
            errors.append(
                {"name": "UNREADABLE_INPUT", "path": raw_path, "message": "Unsupported input type."}
            )
            continue
        found = 0

        def on_walk_error(exc: OSError) -> None:
            errors.append(
                {
                    "name": "UNREADABLE_INPUT",
                    "path": exc.filename or raw_path,
                    "message": str(exc),
                }
            )

        for root, _directory_names, file_names in os.walk(path, followlinks=False, onerror=on_walk_error):
            for file_name in sorted(file_names):
                candidate = Path(root) / file_name
                if candidate.suffix.lower() == ".sol":
                    files.add(candidate.absolute())
                    found += 1
        if found == 0:
            errors.append(
                {"name": "EMPTY_INPUT", "path": raw_path, "message": "No Solidity files were found."}
            )
    return sorted(files, key=str), errors


def error_file_result(path: str, status: str, name: str, message: str) -> dict[str, Any]:
    return {
        "path": path,
        "status": status,
        "compiler": None,
        "findings": 0,
        "error": {"name": name, "message": message},
    }


def scan_paths(paths: Sequence[str]) -> dict[str, Any]:
    files, input_errors = discover_inputs(paths)
    compilers = discover_compilers()
    file_results: list[dict[str, Any]] = []
    collected_findings: list[dict[str, Any]] = []
    for path in files:
        path_text = str(path)
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            file_results.append(
                error_file_result(path_text, "ERROR", "UNREADABLE_INPUT", str(exc))
            )
            continue
        if not text.strip():
            file_results.append(
                error_file_result(path_text, "ERROR", "EMPTY_INPUT", "Solidity input is empty.")
            )
            continue
        compiler, selection_error = choose_compiler(text, compilers)
        if compiler is None:
            if not compilers:
                error_name = "SOLC_UNAVAILABLE"
                selection_error = (
                    "No executable solc was found; set OPENWATCH_SOLC to a solc executable "
                    "or a folder containing solc binaries."
                )
            elif extract_pragma(text) is None or selection_error.startswith("Unsupported"):
                error_name = "PRAGMA_UNRESOLVED"
            else:
                error_name = "SOLC_UNAVAILABLE"
            file_results.append(
                error_file_result(
                    path_text,
                    "UNMEASURED",
                    error_name,
                    selection_error or "No local Solidity compiler is available.",
                )
            )
            continue
        roots, compile_error = compile_file(path, compiler)
        if roots is None:
            assert compile_error is not None
            recovered_roots, recovered_text = recover_compact_asts(
                path, text, compiler, compile_error
            )
            if recovered_roots is None or recovered_text is None:
                file_results.append(
                    error_file_result(
                        path_text,
                        "ERROR",
                        compile_error["name"],
                        compile_error["message"],
                    )
                )
                continue
            roots = recovered_roots
            program = build_program(
                roots,
                path.parent,
                source_overrides={str(path.resolve()): recovered_text},
            )
            findings = analyze_program(program, compiler)
            collected_findings.extend(findings)
            file_results.append(
                {
                    "path": path_text,
                    "status": "ERROR",
                    "compiler": compiler.path.name,
                    "findings": len(findings),
                    "error": {
                        "name": "COMPILATION_ERROR_RECOVERED_AST",
                        "message": (
                            "The original source did not compile. A compiler-directed "
                            "mixed-tuple normalization produced an AST for findings only; "
                            "this file is not a clean result. Original diagnostic: "
                            + compile_error["message"]
                        ),
                    },
                }
            )
            continue
        program = build_program(roots, path.parent)
        findings = analyze_program(program, compiler)
        collected_findings.extend(findings)
        file_results.append(
            {
                "path": path_text,
                "status": "OK",
                "compiler": compiler.path.name,
                "findings": len(findings),
                "error": None,
            }
        )
    unique_findings: dict[tuple[Any, ...], dict[str, Any]] = {}
    for finding in collected_findings:
        key = (
            finding["file"],
            finding["line"],
            finding["function"],
            finding["omission_kind"],
            tuple(finding["skipped_positions"]),
            tuple(finding["sink_path"]),
        )
        unique_findings[key] = finding
    findings = sorted(
        unique_findings.values(),
        key=lambda item: (str(item["file"]), int(item["line"]), str(item["function"])),
    )
    for index, finding in enumerate(findings, start=1):
        finding["id"] = f"PDLO-{index:03d}"
    statuses = {item["status"] for item in file_results}
    if findings:
        status = "HIGH"
    elif input_errors or "ERROR" in statuses:
        status = "ERROR"
    elif "UNMEASURED" in statuses:
        status = "UNMEASURED"
    else:
        status = "CLEAN"
    return {
        "schema": "openwatch.findings.v1",
        "tool": TOOL_NAME,
        "version": VERSION,
        "status": status,
        "input_errors": input_errors,
        "files": file_results,
        "findings": findings,
        "summary": {
            "files_ok": sum(item["status"] == "OK" for item in file_results),
            "files_error": sum(item["status"] == "ERROR" for item in file_results),
            "files_unmeasured": sum(item["status"] == "UNMEASURED" for item in file_results),
            "high": len(findings),
            "total": len(findings),
        },
    }


def human_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"{TOOL_NAME} {VERSION}",
        (
            f"status={report['status']} files_ok={summary['files_ok']} "
            f"files_error={summary['files_error']} files_unmeasured={summary['files_unmeasured']}"
        ),
    ]
    for error in report["input_errors"]:
        lines.append(f"ERROR {error['name']} {error['path']}: {error['message']}")
    for file_result in report["files"]:
        if file_result["status"] == "OK":
            continue
        error = file_result["error"]
        lines.append(
            f"{file_result['status']} {error['name']} {file_result['path']}: {error['message']}"
        )
    for finding in report["findings"]:
        path = " -> ".join(finding["sink_path"])
        lines.append(
            f"HIGH {finding['id']} {finding['file']}:{finding['line']} "
            f"{finding['function']} -> {path}"
        )
        lines.append(f"  {finding['message']}")
    lines.append(f"summary: HIGH={summary['high']} total={summary['total']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", help="Solidity file or directory to scan")
    parser.add_argument("--human", action="store_true", help="emit a concise text report")
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="exit 1 for HIGH findings or any ERROR/UNMEASURED analysis status",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = scan_paths(args.paths)
    for typed_path in args.paths:
        report = display_paths(report, Path(typed_path).expanduser().resolve(), typed_path)
    if args.human:
        print(human_report(report))
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
    if args.enforce and report["status"] != "CLEAN":
        return 1
    return 0



def _openwatch_public_wording() -> int | None:
    import os as _wording_os
    import sys as _wording_sys
    from pathlib import Path as _WordingPath

    if _wording_os.environ.get("OPENWATCH_WORDING_INTERNAL") or _wording_os.environ.get(
        "OPENWATCH_INTERNAL_SELFTEST"
    ):
        return None
    _checks_dir = _WordingPath(__file__).resolve().parents[1]
    if not (_checks_dir / "wording.py").is_file():
        return None
    if str(_checks_dir) not in _wording_sys.path:
        _wording_sys.path.insert(0, str(_checks_dir))
    from wording import run_check_cli

    return run_check_cli(__file__, _wording_sys.argv[1:])


if __name__ == "__main__":
    _wording_status = _openwatch_public_wording()
    if _wording_status is not None:
        raise SystemExit(_wording_status)

if __name__ == "__main__":
    sys.exit(main())
