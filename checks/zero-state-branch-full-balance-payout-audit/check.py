#!/usr/bin/env python3
"""Slither structural detector for degenerate-branch full-balance payouts."""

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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence


DETECTOR = "zero-state-branch-full-balance-payout-audit"
SCHEMA = "openwatch.findings.v1"
RULE = "zero-state-branch-full-balance-payout"
STATE_RULE = "unprivileged-degenerate-state-writer"
VULN_CLASS = "degenerate-state-unbounded-redemption"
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
class ValueInfo:
    states: frozenset[str] = field(default_factory=frozenset)
    parameters: frozenset[str] = field(default_factory=frozenset)
    balances: frozenset[str] = field(default_factory=frozenset)
    weighted_parameters: frozenset[str] = field(default_factory=frozenset)
    constants: frozenset[str] = field(default_factory=frozenset)
    self_address: bool = False


@dataclass(frozen=True)
class Guard:
    function: Any
    node: Any
    state_key: str
    state_name: str
    bound: str
    comparison: str
    evidence: str
    dangerous_true_branch: bool
    line: int


@dataclass(frozen=True)
class TransferEvent:
    node: Any
    function: Any
    line: int
    kind: str
    evidence: str
    amount_evidence: str
    amount: ValueInfo
    route: tuple[str, ...]


@dataclass(frozen=True)
class CallAction:
    node: Any
    callee: Any
    bindings: dict[int, ValueInfo]


@dataclass(frozen=True)
class GuardAssessment:
    restricted: bool
    kind: str
    detail: str
    state_keys: frozenset[str] = field(default_factory=frozenset)


def canonical_function(function: Any) -> str:
    return str(
        getattr(function, "canonical_name", None)
        or getattr(function, "full_name", None)
        or function
    )


def state_key(variable: Any) -> str:
    return "STATE:" + str(
        getattr(variable, "canonical_name", None)
        or getattr(variable, "name", variable)
    )


def state_label(key: str) -> str:
    return key.partition(":")[2]


def parameter_key(function: Any, index: int) -> str:
    return f"PARAM:{canonical_function(function)}:{index}"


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


def is_state_variable(value: Any) -> bool:
    return type(value).__name__ == "StateVariable"


def is_constant(value: Any) -> bool:
    return type(value).__name__ == "Constant"


def is_modifier(function: Any) -> bool:
    return type(function).__name__ == "Modifier"


def is_sender(value: Any) -> bool:
    name = str(getattr(value, "name", value)).replace(" ", "")
    return name in {"msg.sender", "tx.origin", "_msgSender()"}


def is_this(value: Any) -> bool:
    return type(value).__name__ == "SolidityVariable" and str(
        getattr(value, "name", value)
    ) == "this"


def is_numeric_parameter(value: Any) -> bool:
    value_type = getattr(value, "type", None)
    if type(value_type).__name__ != "ElementaryType":
        return False
    label = str(value_type)
    return label.startswith("uint") or label.startswith("int") or label.startswith("fixed") or label.startswith("ufixed")


def constant_label(value: Any) -> str:
    raw = getattr(value, "value", None)
    return str(raw if raw is not None else value)


def merge_infos(values: Iterable[ValueInfo]) -> ValueInfo:
    states: set[str] = set()
    parameters: set[str] = set()
    balances: set[str] = set()
    weighted: set[str] = set()
    constants: set[str] = set()
    self_address = False
    for value in values:
        states.update(value.states)
        parameters.update(value.parameters)
        balances.update(value.balances)
        weighted.update(value.weighted_parameters)
        constants.update(value.constants)
        self_address = self_address or value.self_address
    return ValueInfo(
        states=frozenset(states),
        parameters=frozenset(parameters),
        balances=frozenset(balances),
        weighted_parameters=frozenset(weighted),
        constants=frozenset(constants),
        self_address=self_address,
    )


def call_name(ir: Any) -> str:
    function = getattr(ir, "function", None)
    name = getattr(function, "name", None)
    if name:
        return str(name)
    name = getattr(ir, "function_name", None)
    return str(name) if name is not None else ""


def binary_name(ir: Any) -> str:
    return str(getattr(ir, "type", "")).rpartition(".")[2]


def display_value(value: Any) -> str:
    return str(getattr(value, "name", None) or value)


class StructuralAnalyzer:
    def __init__(self, slither: Any, display_path: str):
        self.slither = slither
        self.display_path = display_path
        self.functions: list[Any] = []
        self.function_ids: set[int] = set()
        self.parameter_labels: dict[str, str] = {}

        for contract in list(getattr(slither, "contracts", []) or []):
            for function in list(getattr(contract, "functions_and_modifiers_declared", []) or []):
                self.functions.append(function)
                self.function_ids.add(id(function))
                for index, parameter in enumerate(list(getattr(function, "parameters", []) or [])):
                    key = parameter_key(function, index)
                    self.parameter_labels[key] = str(
                        getattr(parameter, "name", None) or f"parameter_{index}"
                    )

    def base_info(
        self,
        value: Any,
        environment: dict[int, ValueInfo],
        parameter_infos: dict[int, ValueInfo],
    ) -> ValueInfo:
        if value is None:
            return ValueInfo()
        if is_state_variable(value):
            return ValueInfo(states=frozenset({state_key(value)}))
        if is_constant(value):
            return ValueInfo(constants=frozenset({constant_label(value)}))
        if is_this(value):
            return ValueInfo(self_address=True)
        if id(value) in parameter_infos:
            return parameter_infos[id(value)]
        return environment.get(id(value), ValueInfo())

    def infos_for(
        self,
        values: Iterable[Any],
        environment: dict[int, ValueInfo],
        parameter_infos: dict[int, ValueInfo],
    ) -> ValueInfo:
        return merge_infos(
            self.base_info(value, environment, parameter_infos) for value in values
        )

    @staticmethod
    def comparison_guard(
        function: Any,
        node: Any,
        ir: Any,
        left: ValueInfo,
        right: ValueInfo,
    ) -> Optional[Guard]:
        comparison = binary_name(ir)
        supported = {
            "EQUAL",
            "NOT_EQUAL",
            "LESS",
            "LESS_EQUAL",
            "GREATER",
            "GREATER_EQUAL",
        }
        if comparison not in supported:
            return None

        left_bound = bool(left.constants or left.states)
        right_bound = bool(right.constants or right.states)
        guard_on_left = bool(left.states and right_bound)
        guard_on_right = bool(right.states and left_bound)
        if not guard_on_left and not guard_on_right:
            return None

        if guard_on_left:
            guard_key = sorted(left.states)[0]
            bound_values = sorted(right.states) + sorted(right.constants)
        else:
            guard_key = sorted(right.states)[0]
            bound_values = sorted(left.states) + sorted(left.constants)

        if comparison == "EQUAL":
            dangerous_true = True
        elif comparison == "NOT_EQUAL":
            dangerous_true = False
        elif comparison in {"LESS", "LESS_EQUAL"}:
            dangerous_true = guard_on_left
        else:
            dangerous_true = not guard_on_left

        return Guard(
            function=function,
            node=node,
            state_key=guard_key,
            state_name=state_label(guard_key),
            bound=", ".join(state_label(value) if value.startswith("STATE:") else value for value in bound_values),
            comparison=comparison,
            evidence=str(ir),
            dangerous_true_branch=dangerous_true,
            line=node_line(node),
        )

    def direct_model(
        self,
        function: Any,
        supplied_bindings: Optional[dict[int, ValueInfo]] = None,
    ) -> tuple[list[Guard], list[TransferEvent | CallAction]]:
        supplied_bindings = supplied_bindings or {}
        parameter_infos: dict[int, ValueInfo] = {}
        for index, parameter in enumerate(list(getattr(function, "parameters", []) or [])):
            if id(parameter) in supplied_bindings:
                parameter_infos[id(parameter)] = supplied_bindings[id(parameter)]
            elif is_numeric_parameter(parameter):
                parameter_infos[id(parameter)] = ValueInfo(
                    parameters=frozenset({parameter_key(function, index)})
                )
            else:
                parameter_infos[id(parameter)] = ValueInfo()

        environment: dict[int, ValueInfo] = {}
        guards: list[Guard] = []
        actions: list[TransferEvent | CallAction] = []
        nodes = sorted(
            list(getattr(function, "nodes", []) or []),
            key=lambda value: (node_start(value), int(getattr(value, "node_id", 0))),
        )

        for node in nodes:
            condition_inputs: set[int] = set()
            for condition_ir in list(getattr(node, "irs", []) or []):
                if type(condition_ir).__name__ == "Condition":
                    condition_inputs.update(id(value) for value in read_values(condition_ir))

            for ir in list(getattr(node, "irs", []) or []):
                kind = type(ir).__name__
                lvalue = getattr(ir, "lvalue", None)

                if kind == "Binary":
                    left_value = getattr(ir, "variable_left", None)
                    right_value = getattr(ir, "variable_right", None)
                    left = self.base_info(left_value, environment, parameter_infos)
                    right = self.base_info(right_value, environment, parameter_infos)
                    combined = merge_infos((left, right))
                    if binary_name(ir) in {"MULTIPLICATION", "DIVISION"} and combined.balances:
                        combined = ValueInfo(
                            states=combined.states,
                            parameters=combined.parameters,
                            balances=combined.balances,
                            weighted_parameters=frozenset(
                                set(combined.weighted_parameters).union(combined.parameters)
                            ),
                            constants=combined.constants,
                            self_address=combined.self_address,
                        )
                    if lvalue is not None:
                        environment[id(lvalue)] = combined
                    if (
                        str(getattr(node, "type", "")).endswith(("IF", "IFLOOP"))
                        and lvalue is not None
                        and id(lvalue) in condition_inputs
                    ):
                        guard = self.comparison_guard(function, node, ir, left, right)
                        if guard is not None:
                            guards.append(guard)
                    continue

                if kind == "HighLevelCall" and call_name(ir) == "balanceOf":
                    arguments = list(getattr(ir, "arguments", []) or [])
                    account = (
                        self.base_info(arguments[0], environment, parameter_infos)
                        if arguments
                        else ValueInfo()
                    )
                    if lvalue is not None and account.self_address:
                        destination = display_value(getattr(ir, "destination", None))
                        environment[id(lvalue)] = ValueInfo(
                            balances=frozenset({f"{destination}.balanceOf(address(this))"})
                        )
                    elif lvalue is not None:
                        environment[id(lvalue)] = self.infos_for(
                            read_values(ir), environment, parameter_infos
                        )
                    continue

                if kind == "SolidityCall":
                    solidity_function = str(getattr(ir, "function", ""))
                    arguments = list(getattr(ir, "arguments", []) or [])
                    if solidity_function == "balance(address)" and arguments:
                        account = self.base_info(arguments[0], environment, parameter_infos)
                        if lvalue is not None and account.self_address:
                            environment[id(lvalue)] = ValueInfo(
                                balances=frozenset({"address(this).balance"})
                            )
                        elif lvalue is not None:
                            environment[id(lvalue)] = self.infos_for(
                                read_values(ir), environment, parameter_infos
                            )
                    elif lvalue is not None:
                        environment[id(lvalue)] = self.infos_for(
                            read_values(ir), environment, parameter_infos
                        )
                    continue

                if kind in {"HighLevelCall", "LibraryCall"} and call_name(ir) in {
                    "transfer",
                    "safeTransfer",
                }:
                    arguments = list(getattr(ir, "arguments", []) or [])
                    if arguments:
                        amount_value = arguments[-1]
                        amount = self.base_info(amount_value, environment, parameter_infos)
                        actions.append(
                            TransferEvent(
                                node=node,
                                function=function,
                                line=node_line(node),
                                kind=call_name(ir),
                                evidence=str(ir),
                                amount_evidence=display_value(amount_value),
                                amount=amount,
                                route=(canonical_function(function),),
                            )
                        )
                    if lvalue is not None:
                        environment[id(lvalue)] = self.infos_for(
                            read_values(ir), environment, parameter_infos
                        )
                    continue

                if kind in {"Transfer", "Send"}:
                    amount_value = getattr(ir, "call_value", None)
                    amount = self.base_info(amount_value, environment, parameter_infos)
                    actions.append(
                        TransferEvent(
                            node=node,
                            function=function,
                            line=node_line(node),
                            kind="native-transfer" if kind == "Transfer" else "native-send",
                            evidence=str(ir),
                            amount_evidence=display_value(amount_value),
                            amount=amount,
                            route=(canonical_function(function),),
                        )
                    )
                    continue

                if kind == "LowLevelCall":
                    amount_value = getattr(ir, "call_value", None)
                    if amount_value is not None and str(amount_value):
                        amount = self.base_info(amount_value, environment, parameter_infos)
                        actions.append(
                            TransferEvent(
                                node=node,
                                function=function,
                                line=node_line(node),
                                kind="native-call",
                                evidence=str(ir),
                                amount_evidence=display_value(amount_value),
                                amount=amount,
                                route=(canonical_function(function),),
                            )
                        )
                    if lvalue is not None:
                        environment[id(lvalue)] = self.infos_for(
                            read_values(ir), environment, parameter_infos
                        )
                    continue

                if kind == "InternalCall":
                    callee = getattr(ir, "function", None)
                    if (
                        callee is not None
                        and id(callee) in self.function_ids
                        and not is_modifier(callee)
                    ):
                        bindings: dict[int, ValueInfo] = {}
                        arguments = list(getattr(ir, "arguments", []) or [])
                        parameters = list(getattr(callee, "parameters", []) or [])
                        for parameter, argument in zip(parameters, arguments):
                            bindings[id(parameter)] = self.base_info(
                                argument, environment, parameter_infos
                            )
                        actions.append(CallAction(node=node, callee=callee, bindings=bindings))
                    if lvalue is not None:
                        environment[id(lvalue)] = self.infos_for(
                            read_values(ir), environment, parameter_infos
                        )
                    continue

                if lvalue is not None:
                    environment[id(lvalue)] = self.infos_for(
                        read_values(ir), environment, parameter_infos
                    )

        return guards, actions

    @staticmethod
    def reachable_nodes(start: Any) -> set[Any]:
        if start is None:
            return set()
        reached: set[Any] = set()
        queue: deque[Any] = deque([start])
        while queue:
            node = queue.popleft()
            if node in reached:
                continue
            reached.add(node)
            queue.extend(list(getattr(node, "sons", []) or []))
        return reached

    def guarded_nodes(self, guard: Guard) -> set[Any]:
        true_start = getattr(guard.node, "son_true", None)
        false_start = getattr(guard.node, "son_false", None)
        true_nodes = self.reachable_nodes(true_start)
        false_nodes = self.reachable_nodes(false_start)
        selected = true_nodes if guard.dangerous_true_branch else false_nodes
        other = false_nodes if guard.dangerous_true_branch else true_nodes
        return selected.difference(other)

    def expand_transfers(
        self,
        action: TransferEvent | CallAction,
        active: frozenset[int],
        parent_route: tuple[str, ...],
    ) -> list[TransferEvent]:
        if isinstance(action, TransferEvent):
            function_name = canonical_function(action.function)
            route = parent_route
            if not route or route[-1] != function_name:
                route = route + (function_name,)
            return [
                TransferEvent(
                    node=action.node,
                    function=action.function,
                    line=action.line,
                    kind=action.kind,
                    evidence=action.evidence,
                    amount_evidence=action.amount_evidence,
                    amount=action.amount,
                    route=route,
                )
            ]

        callee_id = id(action.callee)
        if callee_id in active:
            return []
        _, nested_actions = self.direct_model(action.callee, action.bindings)
        callee_name = canonical_function(action.callee)
        route = parent_route
        if not route or route[-1] != callee_name:
            route = route + (callee_name,)
        transfers: list[TransferEvent] = []
        for nested in nested_actions:
            transfers.extend(
                self.expand_transfers(nested, active.union({callee_id}), route)
            )
        return transfers

    def transfers_for_guard(self, guard: Guard) -> list[TransferEvent]:
        _, actions = self.direct_model(guard.function)
        branch_nodes = self.guarded_nodes(guard)
        transfers: list[TransferEvent] = []
        for action in actions:
            if action.node not in branch_nodes:
                continue
            transfers.extend(
                self.expand_transfers(
                    action,
                    frozenset({id(guard.function)}),
                    (canonical_function(guard.function),),
                )
            )
        unique: dict[tuple[str, int, str, str], TransferEvent] = {}
        for transfer in transfers:
            key = (
                canonical_function(transfer.function),
                transfer.line,
                transfer.kind,
                transfer.amount_evidence,
            )
            unique[key] = transfer
        return list(unique.values())

    def reverse_graph(self) -> dict[Any, set[Any]]:
        reverse: dict[Any, set[Any]] = defaultdict(set)
        for function in self.functions:
            if is_modifier(function):
                continue
            for node in list(getattr(function, "nodes", []) or []):
                for ir in list(getattr(node, "irs", []) or []):
                    if type(ir).__name__ != "InternalCall":
                        continue
                    callee = getattr(ir, "function", None)
                    if callee is None or id(callee) not in self.function_ids or is_modifier(callee):
                        continue
                    reverse[callee].add(function)
        return reverse

    @staticmethod
    def caller_restrictions(unit: Any) -> list[tuple[frozenset[str], bool]]:
        candidates: dict[int, tuple[frozenset[str], bool]] = {}
        confirmed: list[tuple[frozenset[str], bool]] = []
        origins: dict[int, tuple[frozenset[str], bool]] = {}

        nodes = sorted(
            list(getattr(unit, "nodes", []) or []),
            key=lambda value: (node_start(value), int(getattr(value, "node_id", 0))),
        )
        for node in nodes:
            for ir in list(getattr(node, "irs", []) or []):
                kind = type(ir).__name__
                lvalue = getattr(ir, "lvalue", None)

                if kind in {"Assignment", "TypeConversion"} and lvalue is not None:
                    states: set[str] = set()
                    fixed = False
                    for value in read_values(ir):
                        if is_state_variable(value):
                            states.add(state_key(value))
                        elif is_constant(value):
                            fixed = True
                        elif id(value) in origins:
                            value_states, value_fixed = origins[id(value)]
                            states.update(value_states)
                            fixed = fixed or value_fixed
                    if states or fixed:
                        origins[id(lvalue)] = (frozenset(states), fixed)
                    continue

                if kind == "Index" and lvalue is not None:
                    base = getattr(ir, "variable_left", None)
                    key = getattr(ir, "variable_right", None)
                    if is_state_variable(base) and is_sender(key):
                        candidates[id(lvalue)] = (
                            frozenset({state_key(base)}),
                            False,
                        )
                    continue

                if kind == "Binary" and binary_name(ir) in {"EQUAL", "NOT_EQUAL"}:
                    reads = read_values(ir)
                    if any(is_sender(value) for value in reads) and lvalue is not None:
                        states: set[str] = set()
                        fixed = False
                        for value in reads:
                            if is_sender(value):
                                continue
                            if is_state_variable(value):
                                states.add(state_key(value))
                            elif is_constant(value):
                                fixed = True
                            elif id(value) in origins:
                                value_states, value_fixed = origins[id(value)]
                                states.update(value_states)
                                fixed = fixed or value_fixed
                        if states or fixed:
                            candidates[id(lvalue)] = (frozenset(states), fixed)
                    continue

                if kind == "SolidityCall":
                    function_name = str(getattr(ir, "function", ""))
                    if function_name.startswith("require(") or function_name.startswith("assert("):
                        arguments = list(getattr(ir, "arguments", []) or [])
                        if arguments and id(arguments[0]) in candidates:
                            confirmed.append(candidates[id(arguments[0])])

        return confirmed

    def assess_guard(self, function: Any, unsafe_state: set[str]) -> GuardAssessment:
        facts = list(self.caller_restrictions(function))
        for modifier in list(getattr(function, "modifiers", []) or []):
            facts.extend(self.caller_restrictions(modifier))

        safe_states: set[str] = set()
        influenced_states: set[str] = set()
        for states, fixed in facts:
            if fixed:
                return GuardAssessment(
                    True,
                    "fixed-caller",
                    "caller is structurally compared with a fixed address",
                )
            for key in states:
                if key in unsafe_state:
                    influenced_states.add(key)
                else:
                    safe_states.add(key)

        if safe_states:
            labels = ", ".join(sorted(state_label(value) for value in safe_states))
            return GuardAssessment(
                True,
                "restricted-caller",
                f"caller is restricted by state with no unrestricted writer: {labels}",
                frozenset(safe_states),
            )
        if influenced_states:
            labels = ", ".join(sorted(state_label(value) for value in influenced_states))
            return GuardAssessment(
                False,
                "attacker-influenced-caller",
                f"caller restriction depends on unrestricted state: {labels}",
                frozenset(influenced_states),
            )
        return GuardAssessment(
            False,
            "unrestricted",
            "no structurally enforced caller-address restriction",
        )

    def unsafe_state(self) -> set[str]:
        unsafe: set[str] = set()
        changed = True
        while changed:
            changed = False
            for function in self.functions:
                if is_modifier(function) or getattr(function, "is_constructor", False):
                    continue
                if getattr(function, "visibility", "") not in {"public", "external"}:
                    continue
                if self.assess_guard(function, unsafe).restricted:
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
        queue: deque[tuple[Any, list[Any]]] = deque(
            [(mechanism_function, [mechanism_function])]
        )
        visited: set[int] = set()
        choices: list[tuple[Any, list[Any], GuardAssessment]] = []
        while queue:
            current, path = queue.popleft()
            if id(current) in visited:
                continue
            visited.add(id(current))
            if (
                not is_modifier(current)
                and not getattr(current, "is_constructor", False)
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

    def state_writers(
        self,
        guard: Guard,
        unsafe: set[str],
    ) -> list[Any]:
        writers: list[Any] = []
        for function in self.functions:
            if is_modifier(function) or getattr(function, "is_constructor", False):
                continue
            if getattr(function, "visibility", "") not in {"public", "external"}:
                continue
            if list(getattr(function, "modifiers", []) or []):
                continue
            if self.assess_guard(function, unsafe).restricted:
                continue
            written = {
                state_key(variable)
                for variable in list(getattr(function, "state_variables_written", []) or [])
            }
            if guard.state_key in written:
                writers.append(function)
        writers.sort(key=canonical_function)
        return writers

    def transfer_document(self, transfer: TransferEvent) -> dict[str, Any]:
        return {
            "kind": transfer.kind,
            "function": canonical_function(transfer.function),
            "line": transfer.line,
            "slither_ir": transfer.evidence,
            "route": list(transfer.route),
        }

    def argument_document(self, transfer: TransferEvent) -> dict[str, Any]:
        weighted = sorted(
            self.parameter_labels.get(key, key)
            for key in transfer.amount.weighted_parameters
        )
        return {
            "expression": transfer.amount_evidence,
            "balance_sources": sorted(transfer.amount.balances),
            "share_weighted": bool(weighted),
            "weighted_parameters": weighted,
        }

    def primary_finding(
        self,
        guard: Guard,
        transfer: TransferEvent,
        entry: Any,
        path: list[Any],
        access: GuardAssessment,
    ) -> dict[str, Any]:
        contract = getattr(guard.function, "contract_declarer", None)
        function_name = str(
            getattr(guard.function, "name", canonical_function(guard.function))
        )
        reason = (
            f"{canonical_function(guard.function)} has a {guard.evidence} degenerate branch "
            f"that sends {', '.join(sorted(transfer.amount.balances))} at line {transfer.line} "
            "without multiplication or division by a numeric redemption parameter; "
            f"{canonical_function(entry)} is externally reachable with {access.kind}."
        )
        return {
            "rule": RULE,
            "tier": "unbounded-payout",
            "vuln_class": VULN_CLASS,
            "severity": "HIGH",
            "file": self.display_path,
            "line": transfer.line,
            "contract": str(getattr(contract, "name", "<unknown>")),
            "function": function_name,
            "mechanism_function": canonical_function(guard.function),
            "entry_point": canonical_function(entry),
            "reachability_path": [canonical_function(item) for item in path],
            "guard_variable": guard.state_name,
            "guard": {
                "line": guard.line,
                "comparison": guard.comparison,
                "bound": guard.bound,
                "slither_ir": guard.evidence,
                "selected_branch": "true" if guard.dangerous_true_branch else "false",
            },
            "transfer": self.transfer_document(transfer),
            "unweighted_argument": self.argument_document(transfer),
            "access": {
                "classification": access.kind,
                "detail": access.detail,
            },
            "reason": reason,
        }

    def writer_finding(
        self,
        guard: Guard,
        transfer: TransferEvent,
        entry: Any,
        path: list[Any],
        writer: Any,
    ) -> dict[str, Any]:
        contract = getattr(guard.function, "contract_declarer", None)
        function_name = str(
            getattr(guard.function, "name", canonical_function(guard.function))
        )
        reason = (
            f"{canonical_function(writer)} is a modifier-free external state writer for "
            f"{guard.state_name}, which selects the full-balance payout in "
            f"{canonical_function(guard.function)}. Confirm that callers can drive the value "
            "to the reported bound."
        )
        return {
            "rule": STATE_RULE,
            "tier": "degenerate-state-reachability",
            "vuln_class": VULN_CLASS,
            "severity": "MEDIUM",
            "file": self.display_path,
            "line": guard.line,
            "contract": str(getattr(contract, "name", "<unknown>")),
            "function": function_name,
            "mechanism_function": canonical_function(guard.function),
            "entry_point": canonical_function(entry),
            "reachability_path": [canonical_function(item) for item in path],
            "guard_variable": guard.state_name,
            "guard": {
                "line": guard.line,
                "comparison": guard.comparison,
                "bound": guard.bound,
                "slither_ir": guard.evidence,
                "selected_branch": "true" if guard.dangerous_true_branch else "false",
            },
            "transfer": self.transfer_document(transfer),
            "unweighted_argument": self.argument_document(transfer),
            "state_writer": {
                "function": canonical_function(writer),
                "visibility": str(getattr(writer, "visibility", "")),
                "access_modifiers": [],
            },
            "reason": reason,
        }

    def findings(self) -> list[dict[str, Any]]:
        reverse = self.reverse_graph()
        unsafe = self.unsafe_state()
        findings: list[dict[str, Any]] = []
        seen_primary: set[tuple[str, str, int, str]] = set()
        seen_writer: set[tuple[str, str, str, int]] = set()

        for function in self.functions:
            if is_modifier(function):
                continue
            guards, _ = self.direct_model(function)
            for guard in guards:
                reachability = self.reachable_entry(function, reverse, unsafe)
                if reachability is None:
                    continue
                entry, path, access = reachability
                transfers = self.transfers_for_guard(guard)
                for transfer in transfers:
                    if not transfer.amount.balances:
                        continue
                    if transfer.amount.weighted_parameters:
                        continue
                    primary_key = (
                        canonical_function(function),
                        guard.state_key,
                        transfer.line,
                        transfer.kind,
                    )
                    if primary_key not in seen_primary:
                        seen_primary.add(primary_key)
                        findings.append(
                            self.primary_finding(
                                guard, transfer, entry, path, access
                            )
                        )

                    for writer in self.state_writers(guard, unsafe):
                        writer_key = (
                            canonical_function(function),
                            guard.state_key,
                            canonical_function(writer),
                            transfer.line,
                        )
                        if writer_key in seen_writer:
                            continue
                        seen_writer.add(writer_key)
                        findings.append(
                            self.writer_finding(
                                guard, transfer, entry, path, writer
                            )
                        )

        findings.sort(
            key=lambda value: (
                value["file"],
                value["line"],
                value["severity"],
                value["mechanism_function"],
                value["rule"],
            )
        )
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
        description=(
            "Structurally detect externally reachable degenerate-state branches that "
            "pay a contract's full token or native balance without redemption weighting."
        )
    )
    parser.add_argument("target", help="Solidity file or directory")
    parser.add_argument(
        "--json",
        action="store_true",
        help="retained for detector-runner compatibility",
    )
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
        display_path = (
            str(path.relative_to(root)) if path.is_relative_to(root) else path.name
        )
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
