#!/usr/bin/env python3
"""Slither-IR discriminator for attacker-controlled delegatecall targets."""

from __future__ import annotations

import argparse
import json
import logging
import os
import shlex
import shutil
import subprocess
import sys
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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence


DETECTOR = "guarded-delegatecall-discriminator"
SCHEMA = "openwatch.findings.v1"
RULE = "untrusted-delegatecall-target"
VULN_CLASS = "unprotected-delegatecall"
SEVERITY = "HIGH"

def _python_can_import_slither(python: Path) -> bool:
    try:
        if python.absolute() == Path(sys.executable).absolute():
            import slither  # type: ignore[import-not-found]

            del slither
            return True
        completed = subprocess.run(
            [str(python), "-c", "import slither"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (ImportError, OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def _slither_shebang_python() -> Path | None:
    command = shutil.which("slither")
    if not command:
        return None
    try:
        first_line = Path(command).read_text(encoding="utf-8", errors="replace").splitlines()[0]
        words = shlex.split(first_line[2:].strip()) if first_line.startswith("#!") else []
    except (OSError, IndexError, ValueError):
        return None
    if not words:
        return None
    if Path(words[0]).name == "env":
        names = [word for word in words[1:] if not word.startswith("-")]
        if not names or "python" not in Path(names[0]).name.lower():
            return None
        resolved = shutil.which(names[0])
        return Path(resolved) if resolved else None
    return Path(words[0]) if "python" in Path(words[0]).name.lower() else None


def _slither_python() -> Path | None:
    configured = os.environ.get("OPENWATCH_SLITHER_PYTHON")
    if configured:
        candidate = Path(configured)
        return candidate if candidate.is_file() and _python_can_import_slither(candidate) else None
    running = Path(sys.executable)
    if _python_can_import_slither(running):
        return running
    candidate = _slither_shebang_python()
    return candidate if candidate is not None and _python_can_import_slither(candidate) else None


def _ensure_slither_python() -> bool:
    python = _slither_python()
    if python is None:
        return False
    if python.absolute() != Path(sys.executable).absolute():
        os.execv(str(python), [str(python), str(Path(__file__).resolve()), *sys.argv[1:]])
    return True


def _solc_version(path: Path) -> tuple[int, ...]:
    tail = path.name.rsplit("solc-", 1)[-1]
    pieces: list[int] = []
    for item in tail.split("."):
        if not item.isdigit():
            break
        pieces.append(int(item))
    if len(pieces) >= 3:
        return tuple(pieces)
    try:
        completed = subprocess.run(
            [str(path), "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ()
    for line in completed.stdout.splitlines():
        if "Version:" in line:
            value = line.split("Version:", 1)[1].strip().split("+", 1)[0]
            parts = value.split(".")
            if len(parts) >= 3 and all(part.isdigit() for part in parts[:3]):
                return tuple(int(part) for part in parts[:3])
    return ()


def _version_text(version: tuple[int, ...]) -> str:
    return ".".join(str(item) for item in version[:3])


def _is_release_solc(path: Path) -> bool:
    tail = path.name.rsplit("solc-", 1)[-1]
    return tail == "solc" or tail == _version_text(_solc_version(path))


def _executable_solcs(root: Path, patterns: tuple[str, ...]) -> list[Path]:
    candidates: set[Path] = set()
    for pattern in patterns:
        try:
            candidates.update(
                path.resolve() for path in root.glob(pattern)
                if path.is_file() and os.access(path, os.X_OK)
            )
        except OSError:
            continue
    return sorted(candidates, key=str)


def _find_solcs() -> list[Path]:
    configured = os.environ.get("OPENWATCH_SOLC")
    if configured:
        root = Path(configured)
        if root.is_file() and os.access(root, os.X_OK):
            candidates = [root.resolve()]
        elif root.is_dir():
            candidates = _executable_solcs(root, ("**/solc", "**/solc-*"))
        else:
            candidates = []
    else:
        candidates = []
        on_path = shutil.which("solc")
        if on_path:
            candidates.append(Path(on_path).resolve())
        home = Path.home()
        candidates.extend(_executable_solcs(home / ".solc-select" / "artifacts", ("solc-*/solc-*",)))
        candidates.extend(_executable_solcs(home / ".svm", ("*/solc-*",)))
        candidates.extend(_executable_solcs(home / "Library" / "Application Support" / "svm", ("*/solc-*",)))
    unique = {path for path in candidates if len(_solc_version(path)) >= 3}
    return sorted(unique, key=lambda path: (_solc_version(path), _is_release_solc(path), str(path)))


def _pragma_constraint(source: str) -> str | None:
    marker = "pragma solidity"
    for line in source.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(marker):
            end = stripped.find(";", len(marker))
            if end >= 0:
                return stripped[len(marker) : end].strip() or None
    return None


def _version_value(token: str) -> tuple[tuple[int, int, int], int, bool] | None:
    value = token.strip().removeprefix("v")
    numbers: list[int] = []
    wildcard = False
    for piece in value.split("."):
        if piece.lower() == "x" or piece == "*":
            wildcard = True
            break
        digits = ""
        for character in piece:
            if not character.isdigit():
                break
            digits += character
        if not digits:
            break
        numbers.append(int(digits))
    if not numbers:
        return None
    count = len(numbers)
    while len(numbers) < 3:
        numbers.append(0)
    return (numbers[0], numbers[1], numbers[2]), count, wildcard


def _constraint_groups(constraint: str) -> list[list[tuple[str, str]]]:
    groups: list[list[tuple[str, str]]] = [[]]
    index = 0
    while index < len(constraint):
        if constraint.startswith("||", index):
            groups.append([])
            index += 2
            continue
        if constraint[index].isspace() or constraint[index] == ",":
            index += 1
            continue
        comparison = ""
        for candidate in (">=", "<=", ">", "<", "^", "~", "="):
            if constraint.startswith(candidate, index):
                comparison = candidate
                index += len(candidate)
                break
        start = index
        while index < len(constraint):
            if constraint.startswith("||", index) or constraint[index].isspace() or constraint[index] == ",":
                break
            if index > start and constraint[index] in {">", "<", "^", "~", "="}:
                break
            index += 1
        token = constraint[start:index]
        if token:
            groups[-1].append((comparison, token))
        elif index == start:
            index += 1
    return [group for group in groups if group]


def _satisfies_atom(version: tuple[int, ...], comparison: str, token: str) -> bool:
    parsed = _version_value(token)
    if parsed is None:
        return False
    requested, count, wildcard = parsed
    current = tuple((list(version[:3]) + [0, 0, 0])[:3])
    if wildcard:
        return current[:count] == requested[:count]
    if comparison == ">=":
        return current >= requested
    if comparison == "<=":
        return current <= requested
    if comparison == ">":
        return current > requested
    if comparison == "<":
        return current < requested
    if comparison == "^":
        upper = ((requested[0] + 1, 0, 0) if requested[0] > 0 else
                 (0, requested[1] + 1, 0) if requested[1] > 0 else
                 (0, 0, requested[2] + 1))
        return requested <= current < upper
    if comparison == "~":
        upper = ((requested[0] + 1, 0, 0) if count == 1 else
                 (requested[0], requested[1] + 1, 0))
        return requested <= current < upper
    return current[:count] == requested[:count] if count < 3 else current == requested


def _satisfies(version: tuple[int, ...], constraint: str) -> bool:
    groups = _constraint_groups(constraint)
    return bool(groups) and any(
        all(_satisfies_atom(version, comparison, token) for comparison, token in group)
        for group in groups
    )


def _select_solc(source: str, solcs: list[Path]) -> Path | None:
    constraint = _pragma_constraint(source)
    eligible = [path for path in solcs if not constraint or _satisfies(_solc_version(path), constraint)]
    if not eligible:
        return None
    releases = [path for path in eligible if _is_release_solc(path)]
    return max(releases or eligible, key=lambda path: (_solc_version(path), str(path)))


@dataclass
class TargetConstraint:
    kind: str
    state_origins: set[str]
    target_sources: set[str]
    evidence: str
    line: int


@dataclass
class DestinationDecision:
    tainted: bool
    constrained: bool
    sources: set[str] = field(default_factory=set)
    constraints: list[TargetConstraint] = field(default_factory=list)
    storage_origins: set[str] = field(default_factory=set)
    reason: str = ""


@dataclass
class FlowFacts:
    trusted_state_ids: set[int]
    unsafe_state_ids: set[int]
    tainted: dict[int, set[str]] = field(default_factory=dict)
    storage: dict[int, set[str]] = field(default_factory=dict)
    index_constraints: dict[int, TargetConstraint] = field(default_factory=dict)
    bool_constraints: dict[int, TargetConstraint] = field(default_factory=dict)
    active_constraints: list[TargetConstraint] = field(default_factory=list)

    def seed_parameter(self, variable: Any) -> None:
        self.tainted[id(variable)] = {f"parameter:{variable_label(variable)}"}

    def read_taint(self, variable: Any) -> set[str]:
        if variable is None:
            return set()
        existing = self.tainted.get(id(variable), set())
        if existing:
            return set(existing)
        if is_sender_variable(variable):
            return {"caller identity"}
        if is_state_variable(variable) and id(variable) in self.unsafe_state_ids:
            return {f"attacker-writable storage:{variable_label(variable)}"}
        return set()

    def read_storage(self, variable: Any) -> set[str]:
        if variable is None:
            return set()
        existing = self.storage.get(id(variable), set())
        if existing:
            return set(existing)
        if is_state_variable(variable) and id(variable) in self.trusted_state_ids:
            return {variable_label(variable)}
        return set()

    def mark_lvalue(self, lvalue: Any, reads: Iterable[Any]) -> None:
        if lvalue is None:
            return
        taint_sources: set[str] = set()
        storage_origins: set[str] = set()
        for read in reads:
            taint_sources.update(self.read_taint(read))
            storage_origins.update(self.read_storage(read))
        if taint_sources:
            self.tainted[id(lvalue)] = taint_sources
        elif storage_origins:
            self.storage[id(lvalue)] = storage_origins


def variable_label(variable: Any) -> str:
    for attr in ("canonical_name", "name"):
        value = getattr(variable, attr, None)
        if value:
            return str(value)
    return str(variable)


def is_state_variable(variable: Any) -> bool:
    return type(variable).__name__ == "StateVariable"


def is_sender_variable(variable: Any) -> bool:
    compact = str(variable).replace(" ", "")
    return compact in {"msg.sender", "tx.origin"} or compact.endswith("._msgSender()")


def function_name(function: Any) -> str:
    return getattr(function, "full_name", None) or getattr(function, "name", "<unknown>")


def node_line(node: Any) -> int:
    lines = getattr(getattr(node, "source_mapping", None), "lines", None)
    if lines:
        return int(lines[0])
    return 0


def ir_line(ir: Any) -> int:
    return node_line(getattr(ir, "node", None))


def solidity_call_name(ir: Any) -> str:
    function = getattr(ir, "function", None)
    return str(function) if function is not None else ""


def is_delegatecall_ir(ir: Any) -> bool:
    return type(ir).__name__ == "LowLevelCall" and getattr(ir, "function_name", None) == "delegatecall"


def is_require_or_assert(ir: Any) -> bool:
    if type(ir).__name__ != "SolidityCall":
        return False
    name = solidity_call_name(ir)
    return name.startswith("require(") or name.startswith("assert(")


def read_list(ir: Any) -> list[Any]:
    return list(getattr(ir, "read", []) or [])


def import_slither() -> tuple[Any, Any]:
    from slither.exceptions import SlitherError
    from slither.slither import Slither

    return Slither, SlitherError


def node_has_caller_guard(node: Any) -> bool:
    guarded_conditions: set[int] = set()
    for ir in getattr(node, "irs", []) or []:
        type_name = type(ir).__name__
        if type_name == "Binary":
            reads = read_list(ir)
            has_sender = any(is_sender_variable(read) for read in reads)
            has_state = any(is_state_variable(read) for read in reads)
            if has_sender and has_state and getattr(ir, "lvalue", None) is not None:
                guarded_conditions.add(id(ir.lvalue))
        elif is_require_or_assert(ir):
            args = list(getattr(ir, "arguments", []) or [])
            if args and id(args[0]) in guarded_conditions:
                return True
    return False


def function_has_caller_guard_before(function: Any, node: Any) -> bool:
    if getattr(function, "is_constructor", False):
        return True
    if getattr(function, "visibility", "") not in {"public", "external"}:
        return True
    if list(getattr(function, "modifiers", []) or []):
        return True
    for dominator in getattr(node, "dominators", set()) or set():
        if dominator is node:
            continue
        if node_has_caller_guard(dominator):
            return True
    return False


def record_index_origin(ir: Any, ref_origins: dict[int, set[Any]]) -> None:
    lvalue = getattr(ir, "lvalue", None)
    left = getattr(ir, "variable_left", None)
    if lvalue is None or left is None:
        return
    if is_state_variable(left):
        ref_origins[id(lvalue)] = {left}
        return
    inherited = ref_origins.get(id(left))
    if inherited:
        ref_origins[id(lvalue)] = set(inherited)


def state_writes_for_function(function: Any) -> list[tuple[Any, Any]]:
    writes: list[tuple[Any, Any]] = []
    ref_origins: dict[int, set[Any]] = {}
    for node in getattr(function, "nodes", []) or []:
        for ir in getattr(node, "irs", []) or []:
            type_name = type(ir).__name__
            if type_name in {"Index", "Member"}:
                record_index_origin(ir, ref_origins)
                continue
            lvalue = getattr(ir, "lvalue", None)
            if lvalue is None:
                continue
            if is_state_variable(lvalue):
                writes.append((lvalue, node))
            for origin in ref_origins.get(id(lvalue), set()):
                writes.append((origin, node))
    return writes


def trusted_state_ids(contract: Any) -> tuple[set[int], set[int]]:
    state_variables = list(getattr(contract, "state_variables", []) or [])
    unsafe: set[int] = set()
    for function in list(getattr(contract, "functions", []) or []):
        for state_var, node in state_writes_for_function(function):
            if getattr(function, "is_constructor", False):
                continue
            if not function_has_caller_guard_before(function, node):
                unsafe.add(id(state_var))

    trusted: set[int] = set()
    for state_var in state_variables:
        if id(state_var) not in unsafe:
            trusted.add(id(state_var))
    return trusted, unsafe


def build_index_constraint(facts: FlowFacts, ir: Any) -> Optional[TargetConstraint]:
    left = getattr(ir, "variable_left", None)
    right = getattr(ir, "variable_right", None)
    state_origins = facts.read_storage(left)
    key_sources = facts.read_taint(right)
    if not state_origins or not key_sources:
        return None
    return TargetConstraint(
        kind="target allowlist/registry lookup",
        state_origins=state_origins,
        target_sources=key_sources,
        evidence=str(ir),
        line=ir_line(ir),
    )


def build_binary_constraint(facts: FlowFacts, ir: Any) -> Optional[TargetConstraint]:
    left = getattr(ir, "variable_left", None)
    right = getattr(ir, "variable_right", None)
    left_taint = facts.read_taint(left)
    right_taint = facts.read_taint(right)
    left_storage = facts.read_storage(left)
    right_storage = facts.read_storage(right)
    if left_taint and right_storage:
        return TargetConstraint(
            kind="target equality against stored address",
            state_origins=right_storage,
            target_sources=left_taint,
            evidence=str(ir),
            line=ir_line(ir),
        )
    if right_taint and left_storage:
        return TargetConstraint(
            kind="target equality against stored address",
            state_origins=left_storage,
            target_sources=right_taint,
            evidence=str(ir),
            line=ir_line(ir),
        )
    return None


def process_prefix_ir(facts: FlowFacts, ir: Any) -> None:
    type_name = type(ir).__name__
    lvalue = getattr(ir, "lvalue", None)

    if type_name in {"Index", "Member"}:
        constraint = build_index_constraint(facts, ir) if type_name == "Index" else None
        if constraint and lvalue is not None:
            facts.index_constraints[id(lvalue)] = constraint

        left = getattr(ir, "variable_left", None)
        left_taint = facts.read_taint(left)
        left_storage = facts.read_storage(left)
        if lvalue is not None:
            if left_taint:
                facts.tainted[id(lvalue)] = left_taint
            elif left_storage:
                facts.storage[id(lvalue)] = left_storage
            else:
                facts.mark_lvalue(lvalue, read_list(ir))
        return

    if type_name == "Binary":
        constraint = build_binary_constraint(facts, ir)
        if constraint and lvalue is not None:
            facts.bool_constraints[id(lvalue)] = constraint
        facts.mark_lvalue(lvalue, read_list(ir))
        return

    if is_require_or_assert(ir):
        args = list(getattr(ir, "arguments", []) or [])
        if args:
            arg_id = id(args[0])
            constraint = facts.index_constraints.get(arg_id) or facts.bool_constraints.get(arg_id)
            if constraint:
                facts.active_constraints.append(constraint)
        facts.mark_lvalue(lvalue, read_list(ir))
        return

    facts.mark_lvalue(lvalue, read_list(ir))


def build_flow_facts(function: Any, call_node: Any, call_ir: Any, trusted: set[int], unsafe: set[int]) -> FlowFacts:
    facts = FlowFacts(trusted_state_ids=trusted, unsafe_state_ids=unsafe)
    for parameter in list(getattr(function, "parameters", []) or []):
        facts.seed_parameter(parameter)

    dominators = set(getattr(call_node, "dominators", set()) or set())
    for node in list(getattr(function, "nodes", []) or []):
        if node not in dominators:
            continue
        for ir in getattr(node, "irs", []) or []:
            if ir is call_ir:
                return facts
            process_prefix_ir(facts, ir)
    return facts


def target_constraints_for_sources(facts: FlowFacts, target_sources: set[str]) -> list[TargetConstraint]:
    constraints: list[TargetConstraint] = []
    for constraint in facts.active_constraints:
        if constraint.target_sources.intersection(target_sources):
            constraints.append(constraint)
    return constraints


def target_is_untrusted_destination(decision: DestinationDecision) -> bool:
    # MUTATION_SITE:target_is_untrusted_destination
    return decision.tainted and not decision.constrained


def decide_destination(facts: FlowFacts, destination: Any) -> DestinationDecision:
    target_sources = facts.read_taint(destination)
    storage_origins = facts.read_storage(destination)
    constraints = target_constraints_for_sources(facts, target_sources)

    if storage_origins and not target_sources:
        return DestinationDecision(
            tainted=False,
            constrained=True,
            storage_origins=storage_origins,
            reason="delegatecall destination is read from trusted storage/immutable state",
        )
    if constraints:
        return DestinationDecision(
            tainted=bool(target_sources),
            constrained=True,
            sources=target_sources,
            constraints=constraints,
            reason="delegatecall destination is parameter-derived but constrained by a target-specific guard",
        )
    if target_sources:
        return DestinationDecision(
            tainted=True,
            constrained=False,
            sources=target_sources,
            reason="delegatecall destination flows from caller-controlled input without a target-specific constraint",
        )
    return DestinationDecision(
        tainted=False,
        constrained=False,
        reason="delegatecall destination is not caller-controlled",
    )


def finding_for(path: str, contract: Any, function: Any, ir: Any, decision: DestinationDecision) -> dict[str, Any]:
    destination = getattr(ir, "destination", None)
    line = ir_line(ir)
    source_text = ", ".join(sorted(decision.sources)) or "unknown caller-controlled source"
    reason = (
        f"delegatecall target `{variable_label(destination)}` reaches the call from {source_text}; "
        "caller-role checks such as owner/role modifiers do not constrain the destination address, "
        "and no dominating allowlist, registry lookup, immutable/constant target, or equality check "
        "against a stored target was found."
    )
    return {
        "rule": RULE,
        "vuln_class": VULN_CLASS,
        "severity": SEVERITY,
        "file": path,
        "line": line,
        "contract": getattr(contract, "name", "<unknown>"),
        "function": function_name(function),
        "site": f"{getattr(contract, 'name', '<unknown>')}.{function_name(function)}:{line}",
        "reason": reason,
        "metadata": {
            "target": variable_label(destination),
            "taint_sources": sorted(decision.sources),
            "slither_ir": str(ir),
        },
    }


def dedupe_findings(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    deduped: list[dict[str, Any]] = []
    for finding in findings:
        key = (
            finding.get("rule"),
            finding.get("file"),
            finding.get("line"),
            finding.get("contract"),
            finding.get("function"),
            finding.get("metadata", {}).get("target"),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


def analyze_slither(path: str, solc: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    Slither, SlitherError = import_slither()

    try:
        slither = Slither(path, solc=str(solc))
    except SlitherError as exc:
        return [], [{"file": path, "message": str(exc), "type": "slither"}]
    except Exception as exc:
        return [], [{"file": path, "message": str(exc), "type": type(exc).__name__}]

    findings: list[dict[str, Any]] = []
    for contract in list(getattr(slither, "contracts", []) or []):
        trusted, unsafe = trusted_state_ids(contract)
        for function in list(getattr(contract, "functions_declared", []) or []):
            for node in list(getattr(function, "nodes", []) or []):
                for ir in list(getattr(node, "irs", []) or []):
                    if not is_delegatecall_ir(ir):
                        continue
                    facts = build_flow_facts(function, node, ir, trusted, unsafe)
                    decision = decide_destination(facts, getattr(ir, "destination", None))
                    if target_is_untrusted_destination(decision):
                        findings.append(finding_for(path, contract, function, ir, decision))

    return dedupe_findings(findings), []


def output_document(
    detector: str,
    findings: list[dict[str, Any]],
    errors: list[Any],
    files: int,
    status: str | None = None,
) -> dict[str, Any]:
    by_severity: dict[str, int] = {}
    for finding in findings:
        severity = str(finding.get("severity", "UNKNOWN"))
        by_severity[severity] = by_severity.get(severity, 0) + 1
    result_status = "review" if findings else status or ("error" if errors else "pass")
    return {
        "detector": detector,
        "schema": SCHEMA,
        "status": result_status,
        "findings": findings,
        "errors": errors,
        "summary": {
            "files": files,
            "total": len(findings),
            "by_severity": by_severity,
        },
    }


def _solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    if target.is_dir():
        return sorted(path for path in target.rglob("*.sol") if path.is_file())
    return []


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Detect caller-controlled Solidity delegatecall targets using Slither IR.")
    parser.add_argument("target", help="Solidity source file or folder to scan")
    parser.add_argument("--json", action="store_true", help="Emit JSON object output; retained for compatibility")
    parser.add_argument("--enforce", action="store_true", help="Exit 1 for findings or scan errors")
    args = parser.parse_args(argv)

    logging.getLogger("CryticCompile").setLevel(logging.ERROR)
    logging.getLogger("Slither").setLevel(logging.ERROR)

    target = Path(args.target).resolve()
    root = target if target.is_dir() else target.parent
    files = _solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[Any] = []
    status: str | None = None
    if not target.exists():
        errors = [f"Target does not exist: {args.target}."]
        status = "error"
    elif not files:
        errors = [f"No Solidity files were found under {args.target}."]
        status = "error"
    elif not _ensure_slither_python():
        errors = [
            "No Python interpreter with Slither is available; set OPENWATCH_SLITHER_PYTHON or install slither-analyzer."
        ]
        status = "SLITHER_UNAVAILABLE"
    else:
        solcs = _find_solcs()
        for file_path in files:
            display_path = file_path.relative_to(root).as_posix()
            source = file_path.read_text(encoding="utf-8", errors="replace")
            solc = _select_solc(source, solcs)
            if solc is None:
                errors.append(
                    f"No compatible Solidity compiler was found for {display_path}; set OPENWATCH_SOLC to an executable or folder of solc binaries."
                )
                continue
            file_findings, file_errors = analyze_slither(str(file_path), solc)
            findings.extend(file_findings)
            for error in file_errors:
                if isinstance(error, dict):
                    cleaned = dict(error)
                    cleaned["file"] = display_path
                    cleaned["message"] = str(cleaned.get("message", "")).replace(
                        str(file_path), display_path
                    )
                    errors.append(cleaned)
                else:
                    errors.append(str(error).replace(str(file_path), display_path))
        if any("OPENWATCH_SOLC" in str(error) for error in errors):
            status = "SOLC_UNAVAILABLE"
    document = output_document(DETECTOR, dedupe_findings(findings), errors, len(files), status)
    document = display_paths(document, target, args.target)
    print(json.dumps(document, indent=2, sort_keys=True))
    return 1 if args.enforce and (document["status"] != "pass" or findings) else 0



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
    raise SystemExit(main())
