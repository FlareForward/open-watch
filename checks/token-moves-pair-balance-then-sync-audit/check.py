#!/usr/bin/env python3
"""Slither structural detector for pair-balance debit followed by reserve sync."""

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
from collections import defaultdict, deque
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence


DETECTOR = "token-moves-pair-balance-then-sync-audit"
SCHEMA = "openwatch.findings.v1"
RULE = "token-moves-pair-balance-then-sync"
VULN_CLASS = "amm-pair-balance-debit-forced-sync"
NOTICE = "structural reader, not proof"
EXCLUDED_DIRS = frozenset(
    {".git", "broadcast", "cache", "lib", "node_modules", "out", "test", "tests"}
)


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


@dataclass(frozen=True)
class Event:
    kind: str
    targets: frozenset[str]
    line: int
    evidence: str
    origin_function: Any
    first_hop: Any = None


@dataclass(frozen=True)
class CallMarker:
    callee: Any
    bindings: dict[str, frozenset[str]]


@dataclass(frozen=True)
class Mechanism:
    function: Any
    pair_key: str
    debit: Event
    sync: Event


@dataclass(frozen=True)
class GuardAssessment:
    restricted: bool
    kind: str
    detail: str
    state_keys: frozenset[str] = field(default_factory=frozenset)


def canonical_function(function: Any) -> str:
    return str(getattr(function, "canonical_name", None) or getattr(function, "full_name", None) or function)


def state_key(variable: Any) -> str:
    return "STATE:" + str(getattr(variable, "canonical_name", None) or getattr(variable, "name", variable))


def state_label(key: str) -> str:
    return key.partition(":")[2]


def parameter_key(function: Any, index: int) -> str:
    return f"PARAM:{canonical_function(function)}:{index}"


def is_state_variable(variable: Any) -> bool:
    return type(variable).__name__ == "StateVariable"


def is_constant(variable: Any) -> bool:
    return type(variable).__name__ == "Constant"


def is_sender(variable: Any) -> bool:
    compact = str(variable).replace(" ", "")
    return compact in {"msg.sender", "tx.origin"} or compact.endswith("._msgSender()")


def node_line(node: Any) -> int:
    lines = getattr(getattr(node, "source_mapping", None), "lines", None)
    return int(lines[0]) if lines else 0


def node_start(node: Any) -> int:
    start = getattr(getattr(node, "source_mapping", None), "start", None)
    if isinstance(start, int) and start >= 0:
        return start
    return node_line(node) * 1000 + int(getattr(node, "node_id", 0))


def read_values(ir: Any) -> list[Any]:
    return list(getattr(ir, "read", []) or [])


def value_symbols(
    value: Any,
    environment: dict[int, frozenset[str]],
    parameter_symbols: dict[int, str],
) -> frozenset[str]:
    if value is None:
        return frozenset()
    if is_state_variable(value):
        return frozenset({state_key(value)})
    if id(value) in parameter_symbols:
        return frozenset({parameter_symbols[id(value)]})
    return environment.get(id(value), frozenset())


def union_symbols(
    values: Iterable[Any],
    environment: dict[int, frozenset[str]],
    parameter_symbols: dict[int, str],
) -> frozenset[str]:
    result: set[str] = set()
    for value in values:
        result.update(value_symbols(value, environment, parameter_symbols))
    return frozenset(result)


def is_subtraction(ir: Any) -> bool:
    return type(ir).__name__ == "Binary" and str(getattr(ir, "type", "")).endswith("SUBTRACTION")


def call_name(ir: Any) -> str:
    function = getattr(ir, "function", None)
    name = getattr(function, "name", None)
    if name:
        return str(name)
    value = getattr(ir, "function_name", None)
    return str(value) if value is not None else ""


def is_modifier(function: Any) -> bool:
    return type(function).__name__ == "Modifier"


class StructuralAnalyzer:
    def __init__(self, slither: Any, display_path: str):
        self.slither = slither
        self.display_path = display_path
        self.functions: list[Any] = []
        self.function_ids: set[int] = set()
        self._summary_cache: dict[int, list[Event]] = {}
        self._summary_active: set[int] = set()

        for contract in list(getattr(slither, "contracts", []) or []):
            for function in list(getattr(contract, "functions_declared", []) or []):
                self.functions.append(function)
                self.function_ids.add(id(function))

    def direct_items(self, function: Any) -> list[Event | CallMarker]:
        parameters = list(getattr(function, "parameters", []) or [])
        parameter_symbols = {id(value): parameter_key(function, index) for index, value in enumerate(parameters)}
        environment: dict[int, frozenset[str]] = {}
        references: dict[int, tuple[str, frozenset[str]]] = {}
        pending_debits: dict[int, tuple[str, frozenset[str], int, str]] = {}
        sync_payloads: set[int] = set()
        items: list[Event | CallMarker] = []

        nodes = sorted(list(getattr(function, "nodes", []) or []), key=lambda value: (node_start(value), value.node_id))
        for node in nodes:
            line = node_line(node)
            for ir in list(getattr(node, "irs", []) or []):
                kind = type(ir).__name__
                lvalue = getattr(ir, "lvalue", None)

                if kind == "Index":
                    base = getattr(ir, "variable_left", None)
                    key = getattr(ir, "variable_right", None)
                    if lvalue is not None and is_state_variable(base):
                        references[id(lvalue)] = (
                            state_key(base),
                            value_symbols(key, environment, parameter_symbols),
                        )
                    if lvalue is not None:
                        environment[id(lvalue)] = union_symbols(read_values(ir), environment, parameter_symbols)
                    continue

                if is_subtraction(ir):
                    left = getattr(ir, "variable_left", None)
                    reference = references.get(id(left))
                    if reference:
                        mapping_key, targets = reference
                        if lvalue is not None and id(lvalue) == id(left):
                            items.append(
                                Event("debit", targets, line, str(ir), function)
                            )
                        elif lvalue is not None:
                            pending_debits[id(lvalue)] = (mapping_key, targets, line, str(ir))
                    if lvalue is not None:
                        environment[id(lvalue)] = union_symbols(read_values(ir), environment, parameter_symbols)
                    continue

                if kind == "Assignment":
                    destination = references.get(id(lvalue))
                    for read in read_values(ir):
                        pending = pending_debits.get(id(read))
                        if destination and pending and destination[0] == pending[0] and destination[1] == pending[1]:
                            items.append(
                                Event("debit", pending[1], line or pending[2], pending[3], function)
                            )
                    if lvalue is not None:
                        environment[id(lvalue)] = union_symbols(read_values(ir), environment, parameter_symbols)
                    continue

                if kind == "SolidityCall":
                    solidity_function = str(getattr(ir, "function", ""))
                    arguments = list(getattr(ir, "arguments", []) or [])
                    if solidity_function in {"abi.encodeWithSignature()", "abi.encodeWithSelector()"}:
                        if arguments and str(arguments[0]) == "sync()" and lvalue is not None:
                            sync_payloads.add(id(lvalue))
                    if lvalue is not None:
                        environment[id(lvalue)] = union_symbols(read_values(ir), environment, parameter_symbols)
                    continue

                if kind == "InternalCall":
                    callee = getattr(ir, "function", None)
                    if callee is not None and id(callee) in self.function_ids and not is_modifier(callee):
                        bindings: dict[str, frozenset[str]] = {}
                        arguments = list(getattr(ir, "arguments", []) or [])
                        for index, argument in enumerate(arguments):
                            bindings[parameter_key(callee, index)] = value_symbols(
                                argument, environment, parameter_symbols
                            )
                        items.append(CallMarker(callee, bindings))
                    if lvalue is not None:
                        environment[id(lvalue)] = union_symbols(read_values(ir), environment, parameter_symbols)
                    continue

                if kind == "HighLevelCall":
                    name = call_name(ir)
                    destination = getattr(ir, "destination", None)
                    targets = value_symbols(destination, environment, parameter_symbols)
                    if name == "sync":
                        items.append(Event("sync", targets, line, str(ir), function))
                    elif name in {"swap", "burn"}:
                        items.append(Event("pair-accounting", targets, line, str(ir), function))
                    if lvalue is not None:
                        environment[id(lvalue)] = union_symbols(read_values(ir), environment, parameter_symbols)
                    continue

                if kind == "LowLevelCall":
                    arguments = list(getattr(ir, "arguments", []) or [])
                    is_sync_payload = any(id(argument) in sync_payloads for argument in arguments)
                    if getattr(ir, "function_name", None) == "call" and is_sync_payload:
                        destination = getattr(ir, "destination", None)
                        targets = value_symbols(destination, environment, parameter_symbols)
                        items.append(Event("sync", targets, line, str(ir), function))
                    if lvalue is not None:
                        environment[id(lvalue)] = union_symbols(read_values(ir), environment, parameter_symbols)
                    continue

                if lvalue is not None:
                    environment[id(lvalue)] = union_symbols(read_values(ir), environment, parameter_symbols)

        return items

    @staticmethod
    def substitute_targets(targets: frozenset[str], bindings: dict[str, frozenset[str]]) -> frozenset[str]:
        result: set[str] = set()
        for target in targets:
            replacement = bindings.get(target)
            if replacement is None:
                result.add(target)
            else:
                result.update(replacement)
        return frozenset(result)

    def summary(self, function: Any) -> list[Event]:
        function_id = id(function)
        if function_id in self._summary_cache:
            return list(self._summary_cache[function_id])
        if function_id in self._summary_active:
            return []

        self._summary_active.add(function_id)
        events: list[Event] = []
        for item in self.direct_items(function):
            if isinstance(item, Event):
                events.append(item)
                continue
            for nested in self.summary(item.callee):
                events.append(
                    replace(
                        nested,
                        targets=self.substitute_targets(nested.targets, item.bindings),
                        first_hop=item.callee,
                    )
                )
        self._summary_active.remove(function_id)
        self._summary_cache[function_id] = list(events)
        return events

    def raw_mechanisms(self) -> list[Mechanism]:
        mechanisms: list[Mechanism] = []
        for function in self.functions:
            events = self.summary(function)
            for debit_index, debit in enumerate(events):
                if debit.kind != "debit":
                    continue
                for sync_index in range(debit_index + 1, len(events)):
                    sync = events[sync_index]
                    if sync.kind != "sync":
                        continue
                    shared = sorted(
                        target
                        for target in debit.targets.intersection(sync.targets)
                        if target.startswith("STATE:")
                    )
                    for pair_key in shared:
                        accounted = any(
                            event.kind == "pair-accounting" and pair_key in event.targets
                            for event in events[: sync_index + 1]
                        )
                        if not accounted:
                            mechanisms.append(Mechanism(function, pair_key, debit, sync))

        raw_keys = {(id(item.function), item.pair_key) for item in mechanisms}
        filtered: list[Mechanism] = []
        seen: set[tuple[int, str]] = set()
        for item in mechanisms:
            key = (id(item.function), item.pair_key)
            nested_owner = item.debit.first_hop
            inherited_whole = (
                nested_owner is not None
                and nested_owner is item.sync.first_hop
                and (id(nested_owner), item.pair_key) in raw_keys
            )
            if inherited_whole or key in seen:
                continue
            seen.add(key)
            filtered.append(item)
        return filtered

    def reverse_graph(self) -> dict[Any, set[Any]]:
        reverse: dict[Any, set[Any]] = defaultdict(set)
        for function in self.functions:
            for node in list(getattr(function, "nodes", []) or []):
                for ir in list(getattr(node, "irs", []) or []):
                    if type(ir).__name__ not in {"InternalCall", "HighLevelCall"}:
                        continue
                    callee = getattr(ir, "function", None)
                    if callee is None or id(callee) not in self.function_ids or is_modifier(callee):
                        continue
                    reverse[callee].add(function)
        return reverse

    @staticmethod
    def guard_candidates(unit: Any) -> list[tuple[frozenset[str], bool]]:
        candidates: dict[int, tuple[frozenset[str], bool]] = {}
        confirmed: list[tuple[frozenset[str], bool]] = []
        value_origins: dict[int, tuple[frozenset[str], bool]] = {}

        nodes = sorted(list(getattr(unit, "nodes", []) or []), key=lambda value: (node_start(value), value.node_id))
        for node in nodes:
            for ir in list(getattr(node, "irs", []) or []):
                kind = type(ir).__name__
                lvalue = getattr(ir, "lvalue", None)

                if kind in {"Assignment", "TypeConversion"} and lvalue is not None:
                    states: set[str] = set()
                    hard = False
                    for read in read_values(ir):
                        if is_state_variable(read):
                            states.add(state_key(read))
                        elif is_constant(read):
                            hard = True
                        elif id(read) in value_origins:
                            origin_states, origin_hard = value_origins[id(read)]
                            states.update(origin_states)
                            hard = hard or origin_hard
                    if states or hard:
                        value_origins[id(lvalue)] = (frozenset(states), hard)
                    continue

                if kind == "Index" and lvalue is not None:
                    base = getattr(ir, "variable_left", None)
                    key = getattr(ir, "variable_right", None)
                    if is_state_variable(base) and is_sender(key):
                        candidates[id(lvalue)] = (frozenset({state_key(base)}), False)
                    continue

                if kind == "Binary" and str(getattr(ir, "type", "")).endswith(("EQUAL", "NOT_EQUAL")):
                    reads = read_values(ir)
                    senders = [value for value in reads if is_sender(value)]
                    if senders and lvalue is not None:
                        states: set[str] = set()
                        hard = False
                        for value in reads:
                            if is_sender(value):
                                continue
                            if is_state_variable(value):
                                states.add(state_key(value))
                            elif is_constant(value):
                                hard = True
                            elif id(value) in value_origins:
                                origin_states, origin_hard = value_origins[id(value)]
                                states.update(origin_states)
                                hard = hard or origin_hard
                        if states or hard:
                            candidates[id(lvalue)] = (frozenset(states), hard)
                    continue

                if kind == "SolidityCall":
                    name = str(getattr(ir, "function", ""))
                    if name.startswith("require(") or name.startswith("assert("):
                        arguments = list(getattr(ir, "arguments", []) or [])
                        if arguments and id(arguments[0]) in candidates:
                            confirmed.append(candidates[id(arguments[0])])

        return confirmed

    def assess_guard(self, function: Any, unsafe_state: set[str]) -> GuardAssessment:
        facts = list(self.guard_candidates(function))
        for modifier in list(getattr(function, "modifiers", []) or []):
            facts.extend(self.guard_candidates(modifier))

        safe_states: set[str] = set()
        unsafe_states: set[str] = set()
        for states, hard in facts:
            if hard:
                return GuardAssessment(True, "fixed-caller", "caller is compared with a fixed address")
            for key in states:
                if key in unsafe_state:
                    unsafe_states.add(key)
                else:
                    safe_states.add(key)

        if safe_states:
            labels = ", ".join(sorted(state_label(value) for value in safe_states))
            return GuardAssessment(
                True,
                "restricted-caller",
                f"caller is restricted by state that has no unrestricted writer: {labels}",
                frozenset(safe_states),
            )
        if unsafe_states:
            labels = ", ".join(sorted(state_label(value) for value in unsafe_states))
            return GuardAssessment(
                False,
                "attacker-influenced-caller",
                f"caller restriction depends on state written by an unrestricted entry point: {labels}",
                frozenset(unsafe_states),
            )
        return GuardAssessment(
            False,
            "unrestricted-or-time-only",
            "no structurally enforced caller-address restriction; time and amount conditions do not restrict who calls",
        )

    def unsafe_state(self) -> set[str]:
        unsafe: set[str] = set()
        changed = True
        while changed:
            changed = False
            for function in self.functions:
                if getattr(function, "is_constructor", False):
                    continue
                if getattr(function, "visibility", "") not in {"public", "external"}:
                    continue
                assessment = self.assess_guard(function, unsafe)
                if assessment.restricted:
                    continue
                for variable in list(getattr(function, "state_variables_written", []) or []):
                    key = state_key(variable)
                    if key not in unsafe:
                        unsafe.add(key)
                        changed = True
        return unsafe

    def reachable_entry(
        self,
        mechanism_function: Any,
        reverse: dict[Any, set[Any]],
        unsafe: set[str],
    ) -> Optional[tuple[Any, list[Any], GuardAssessment]]:
        queue: deque[tuple[Any, list[Any]]] = deque([(mechanism_function, [mechanism_function])])
        visited: set[int] = set()
        choices: list[tuple[Any, list[Any], GuardAssessment]] = []
        while queue:
            current, path = queue.popleft()
            if id(current) in visited:
                continue
            visited.add(id(current))
            if (
                not getattr(current, "is_constructor", False)
                and getattr(current, "visibility", "") in {"public", "external"}
            ):
                assessment = self.assess_guard(current, unsafe)
                if not assessment.restricted:
                    choices.append((current, path, assessment))
            for caller in sorted(reverse.get(current, set()), key=canonical_function):
                queue.append((caller, [caller] + path))

        if not choices:
            return None
        choices.sort(key=lambda value: (len(value[1]), canonical_function(value[0])))
        return choices[0]

    def finding(self, mechanism: Mechanism, entry: Any, path: list[Any], guard: GuardAssessment) -> dict[str, Any]:
        contract = getattr(mechanism.function, "contract_declarer", None)
        contract_name = str(getattr(contract, "name", "<unknown>"))
        pair = state_label(mechanism.pair_key)
        route = [canonical_function(value) for value in path]
        reason = (
            f"{canonical_function(mechanism.function)} debits {pair} at line {mechanism.debit.line} "
            f"outside pair swap/burn accounting and later syncs the same address at line {mechanism.sync.line}; "
            f"{canonical_function(entry)} is reachable with {guard.kind}."
        )
        return {
            "rule": RULE,
            "vuln_class": VULN_CLASS,
            "severity": "HIGH",
            "file": self.display_path,
            "line": mechanism.debit.line,
            "contract": contract_name,
            "function": str(getattr(mechanism.function, "name", canonical_function(mechanism.function))),
            "mechanism_function": canonical_function(mechanism.function),
            "pair": pair,
            "debit": {
                "line": mechanism.debit.line,
                "slither_ir": mechanism.debit.evidence,
            },
            "sync_call": {
                "line": mechanism.sync.line,
                "slither_ir": mechanism.sync.evidence,
            },
            "guard": {
                "entry_point": canonical_function(entry),
                "classification": guard.kind,
                "detail": guard.detail,
            },
            "reachability_path": route,
            "reason": reason,
        }

    def findings(self) -> list[dict[str, Any]]:
        reverse = self.reverse_graph()
        unsafe = self.unsafe_state()
        findings: list[dict[str, Any]] = []
        for mechanism in self.raw_mechanisms():
            reachability = self.reachable_entry(mechanism.function, reverse, unsafe)
            if reachability is None:
                continue
            entry, path, guard = reachability
            findings.append(self.finding(mechanism, entry, path, guard))

        findings.sort(key=lambda value: (value["file"], value["line"], value["mechanism_function"]))
        return findings


def compile_source(path: Path, solc: Path) -> tuple[Any | None, list[str]]:
    from slither.slither import Slither

    try:
        return Slither(str(path), solc=str(solc)), []
    except BaseException as exc:
        message = " ".join(str(exc).split())
        return None, [f"{solc.name}: {message[:800]}"]


def excluded_solidity_files(target: Path) -> tuple[set[str], int]:
    names: set[str] = set()
    files = 0
    for root, directories, filenames in os.walk(target):
        names.update(name for name in directories if name in EXCLUDED_DIRS)
        files += sum(name.endswith(".sol") for name in filenames)
    return names, files


def solidity_files(target: Path) -> tuple[list[Path], set[str], int]:
    if target.is_file():
        return ([target] if target.suffix == ".sol" else []), set(), 0

    files: list[Path] = []
    excluded_names: set[str] = set()
    excluded_files = 0
    for root, directories, filenames in os.walk(target):
        blocked = [name for name in directories if name in EXCLUDED_DIRS]
        directories[:] = [name for name in directories if name not in EXCLUDED_DIRS]
        for name in blocked:
            names, count = excluded_solidity_files(Path(root) / name)
            excluded_names.add(name)
            excluded_names.update(names)
            excluded_files += count
        files.extend(
            Path(root) / name for name in filenames if name.endswith(".sol")
        )
    return sorted(files), excluded_names, excluded_files


def print_exclusions(names: set[str], files: int) -> None:
    label = ",".join(sorted(names)) if names else "none"
    print(f"EXCLUDED dirs={label} files={files}", file=sys.stderr)


def output_document(
    target: Path,
    files: list[Path],
    findings: list[dict[str, Any]],
    errors: list[dict[str, Any]],
    status: str | None = None,
) -> dict[str, Any]:
    measured = not errors and bool(files)
    result_status = "FINDINGS" if findings else status or ("UNMEASURED" if not measured else "CLEAN")
    return {
        "detector": DETECTOR,
        "schema": SCHEMA,
        "status": result_status,
        "measured": measured,
        "notice": NOTICE,
        "target": str(target),
        "findings": findings,
        "errors": errors,
        "summary": {
            "files": len(files),
            "findings": len(findings),
            "unmeasured_files": len(errors),
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Structurally detect unprivileged AMM pair balance debits followed by sync."
    )
    parser.add_argument("target", help="Solidity file or directory")
    parser.add_argument("--json", action="store_true", help="retained for detector-runner compatibility")
    parser.add_argument("--enforce", action="store_true", help="Exit 1 for findings or scan errors")
    args = parser.parse_args(argv)

    logging.disable(logging.CRITICAL)
    target = Path(args.target).resolve()
    supplied_target = args.target
    if not target.exists():
        print_exclusions(set(), 0)
        document = output_document(
            target,
            [],
            [],
            [{"file": supplied_target, "type": "io", "message": "target does not exist"}],
        )
        document = display_paths(document, target, supplied_target)
        print(json.dumps(document, indent=2, sort_keys=True))
        return 1 if args.enforce else 0

    files, excluded_names, excluded_files = solidity_files(target)
    if not files:
        print_exclusions(excluded_names, excluded_files)
        document = output_document(
            target,
            [],
            [],
            [{"file": ".", "type": "input", "message": "no Solidity files found"}],
        )
        document = display_paths(document, target, supplied_target)
        print(json.dumps(document, indent=2, sort_keys=True))
        return 1 if args.enforce else 0

    if not _ensure_slither_python():
        print_exclusions(excluded_names, excluded_files)
        document = output_document(
            target,
            files,
            [],
            [{
                "file": ".",
                "type": "dependency",
                "message": "No Python interpreter with Slither is available; set OPENWATCH_SLITHER_PYTHON or install slither-analyzer.",
            }],
            "SLITHER_UNAVAILABLE",
        )
        document = display_paths(document, target, supplied_target)
        print(json.dumps(document, indent=2, sort_keys=True))
        return 1 if args.enforce else 0

    print_exclusions(excluded_names, excluded_files)
    root = target if target.is_dir() else target.parent
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    solcs = _find_solcs()
    compiler_unavailable = False
    for path in files:
        display_path = str(path.relative_to(root)) if path.is_relative_to(root) else path.name
        source = path.read_text(encoding="utf-8", errors="replace")
        solc = _select_solc(source, solcs)
        if solc is None:
            compiler_unavailable = True
            errors.append(
                {
                    "file": display_path,
                    "type": "dependency",
                    "message": "No compatible Solidity compiler was found; set OPENWATCH_SOLC to an executable or folder of solc binaries.",
                }
            )
            continue
        slither, compile_errors = compile_source(path, solc)
        if slither is None:
            errors.append(
                {
                    "file": display_path,
                    "type": "compile",
                    "message": " | ".join(compile_errors).replace(str(path), display_path),
                }
            )
            continue
        findings.extend(StructuralAnalyzer(slither, display_path).findings())

    document = output_document(
        target,
        files,
        findings,
        errors,
        "SOLC_UNAVAILABLE" if compiler_unavailable else None,
    )
    document = display_paths(document, target, supplied_target)
    print(json.dumps(document, indent=2, sort_keys=True))
    return 1 if args.enforce and document["status"] != "CLEAN" else 0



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
