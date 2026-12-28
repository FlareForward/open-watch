#!/usr/bin/env python3
"""Read-only structural detector for oracle quorum and collateral-depth risks.

Detection is built on Slither's object model and SlithIR. Solidity source text is
not used to decide findings.
"""

from __future__ import annotations

import argparse
import json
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
from typing import Any, Iterable


DETECTOR_ID = "oracle-quorum-and-collateral-depth-audit"
SUBSTRATE = "slither-object-model"

Tag = tuple[str, str]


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
class ConditionFact:
    binary_op: str
    left_tags: frozenset[Tag]
    right_tags: frozenset[Tag]
    left_constant: int | None
    right_constant: int | None
    evidence: str


@dataclass(frozen=True)
class AggregateFact:
    function_id: str
    function_name: str
    collection_id: str
    kind: str
    evidence: str


@dataclass
class FlowResult:
    return_tags: set[Tag] = field(default_factory=set)
    conditions: list[ConditionFact] = field(default_factory=list)
    aggregates: list[AggregateFact] = field(default_factory=list)
    state_writes: dict[str, set[Tag]] = field(default_factory=dict)
    side_effect_calls: list[tuple[str, set[Tag]]] = field(default_factory=list)
    current_call_count: int = 0

    def merge(self, other: "FlowResult") -> None:
        self.conditions.extend(other.conditions)
        self.aggregates.extend(other.aggregates)
        for key, tags in other.state_writes.items():
            self.state_writes.setdefault(key, set()).update(tags)
        self.side_effect_calls.extend(other.side_effect_calls)
        self.current_call_count += other.current_call_count


def _safe_name(obj: Any) -> str:
    return str(getattr(obj, "name", obj))


def _function_name(function: Any) -> str:
    return str(getattr(function, "full_name", None) or getattr(function, "name", function))


def _function_id(function: Any) -> str:
    canonical = getattr(function, "canonical_name", None) or _function_name(function)
    filename = getattr(getattr(getattr(function, "source_mapping", None), "filename", None), "absolute", "")
    start = getattr(getattr(function, "source_mapping", None), "start", "")
    return f"{filename}:{canonical}@{start}"


def _var_key(var: Any) -> str:
    if var is None:
        return ""
    canonical = getattr(var, "canonical_name", None)
    if canonical:
        return str(canonical)
    return str(var).strip()


def _source_file(function: Any, fallback: Path) -> str:
    filename = getattr(getattr(getattr(function, "source_mapping", None), "filename", None), "absolute", None)
    return str(filename or fallback)


def _is_numeric(var: Any) -> bool:
    type_text = str(getattr(var, "type", "")).lower()
    return type_text.startswith("uint") or type_text.startswith("int") or type_text.startswith("fixed")


def _is_address(var: Any) -> bool:
    return str(getattr(var, "type", "")).lower().startswith("address")


def _is_dynamic_array(var: Any) -> bool:
    type_obj = getattr(var, "type", None)
    return type(type_obj).__name__ == "ArrayType" and bool(getattr(type_obj, "is_dynamic", False))


def _is_mapping(var: Any) -> bool:
    return type(getattr(var, "type", None)).__name__ == "MappingType"


def _int_constant(var: Any) -> int | None:
    if var is None:
        return None
    value = getattr(var, "value", None)
    if value is None and type(var).__name__ == "Constant":
        value = str(var)
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def _lvalue(ir: Any) -> Any | None:
    return getattr(ir, "lvalue", None)


def _reads(ir: Any) -> list[Any]:
    return list(getattr(ir, "read", []) or [])


def _target_function(ir: Any) -> Any | None:
    target = getattr(ir, "function", None)
    return target if target is not None and hasattr(target, "nodes") else None


def _tag_values(tags: Iterable[Tag], kind: str) -> set[str]:
    return {value for tag_kind, value in tags if tag_kind == kind}


def _has_kind(tags: Iterable[Tag], *kinds: str) -> bool:
    wanted = set(kinds)
    return any(kind in wanted for kind, _ in tags)


def _binary_op(ir: Any) -> str:
    op = getattr(ir, "type", None)
    return str(getattr(op, "name", op or "")).upper()


def _is_comparison(binary_op: str) -> bool:
    return binary_op in {
        "GREATER",
        "GREATER_EQUAL",
        "LESS",
        "LESS_EQUAL",
        "EQUAL",
        "NOT_EQUAL",
    }


def _node_is_condition(node: Any) -> bool:
    node_type = str(getattr(node, "type", "")).upper()
    if "IF" in node_type:
        return True
    for ir in getattr(node, "irs", []):
        ir_name = type(ir).__name__
        target = getattr(ir, "function", None)
        target_name = _safe_name(target).split("(", 1)[0] if target is not None else ""
        if ir_name == "Condition" or target_name in {"require", "assert"}:
            return True
        if ir_name == "SolidityCall" and any(token in str(ir) for token in ("require(", "assert(")):
            return True
    return False


def _state_key(var: Any) -> str:
    return str(getattr(var, "canonical_name", None) or _var_key(var))


def _collection_id(var: Any, tags: set[Tag]) -> str:
    if _is_dynamic_array(var):
        return _state_key(var)
    parameters = sorted(_tag_values(tags, "param-list"))
    return parameters[0] if parameters else _var_key(var)


class FlowAnalyzer:
    """Small context-sensitive abstract interpreter over SlithIR."""

    def __init__(self) -> None:
        self._call_serial = 0

    def analyze(self, function: Any) -> FlowResult:
        result = self._eval(function, {}, set())
        for modifier, inputs in self._modifier_inputs(function):
            result.merge(self._eval(modifier, inputs, {_function_id(function)}))
        return result

    def _modifier_inputs(self, function: Any) -> list[tuple[Any, dict[int, set[Tag]]]]:
        output: list[tuple[Any, dict[int, set[Tag]]]] = []
        statements = list(getattr(function, "modifiers_statements", []) or [])
        by_modifier: dict[str, list[Any]] = {}
        for statement in statements:
            modifier = getattr(statement, "modifier", None)
            if modifier is None:
                modifier = getattr(statement, "function", None)
            if modifier is not None:
                by_modifier.setdefault(_function_id(modifier), []).append(statement)
        for modifier in list(getattr(function, "modifiers", []) or []):
            inputs: dict[int, set[Tag]] = {}
            matches = by_modifier.get(_function_id(modifier), [])
            if matches:
                arguments = list(getattr(matches[0], "arguments", []) or [])
                for index, argument in enumerate(arguments):
                    inputs[index] = self._default_tags(argument, {})
            output.append((modifier, inputs))
        return output

    def _default_tags(self, var: Any, deps: dict[str, set[Tag]]) -> set[Tag]:
        key = _var_key(var)
        if key in deps:
            return set(deps[key])
        tags: set[Tag] = set()
        if type(var).__name__ == "StateVariable":
            tags.add(("state", _state_key(var)))
        if type(var).__name__ in {"SolidityVariable", "SolidityVariableComposed"} and str(var) == "block.timestamp":
            tags.add(("time", "block.timestamp"))
        return tags

    def _eval(
        self,
        function: Any,
        param_inputs: dict[int, set[Tag]],
        stack: set[str],
    ) -> FlowResult:
        fid = _function_id(function)
        if fid in stack:
            return FlowResult()
        stack = set(stack)
        stack.add(fid)
        result = FlowResult()
        deps: dict[str, set[Tag]] = {}
        ops: dict[str, set[str]] = {}
        ref_state: dict[str, str] = {}
        ref_collection: dict[str, str] = {}
        array_contents: dict[str, set[Tag]] = {}
        comparisons: dict[str, ConditionFact] = {}

        for index, parameter in enumerate(list(getattr(function, "parameters", []) or [])):
            tags = set(param_inputs.get(index, set()))
            if not tags:
                if _is_dynamic_array(parameter):
                    tags.add(("param-list", f"{fid}:param:{index}"))
                elif _is_numeric(parameter):
                    tags.add(("numeric-param", f"{fid}:param:{index}"))
                elif _is_address(parameter):
                    tags.add(("key-param", f"{fid}:param:{index}"))
                else:
                    tags.add(("param", f"{fid}:param:{index}"))
            deps[_var_key(parameter)] = tags

        for node in list(getattr(function, "nodes", []) or []):
            node_comparison_keys: list[str] = []
            for ir in list(getattr(node, "irs", []) or []):
                ir_name = type(ir).__name__
                lvar = _lvalue(ir)
                lkey = _var_key(lvar)

                if ir_name == "Length":
                    value = getattr(ir, "value", None)
                    base_tags = self._default_tags(value, deps)
                    cid = _collection_id(value, base_tags)
                    deps[lkey] = base_tags | {("length", cid)}
                    ops[lkey] = set()
                    continue

                if ir_name == "Index":
                    base = getattr(ir, "variable_left", None)
                    index_var = getattr(ir, "variable_right", None)
                    base_tags = self._default_tags(base, deps)
                    index_tags = self._default_tags(index_var, deps)
                    out_tags = set(base_tags) | set(index_tags)
                    if _is_mapping(base) or _has_kind(base_tags, "state"):
                        state_ids = _tag_values(base_tags, "state") or {_state_key(base)}
                        for state_id in state_ids:
                            out_tags.add(("indexed-state", state_id))
                            ref_state[lkey] = state_id
                    if _is_dynamic_array(base) or _has_kind(base_tags, "param-list"):
                        cid = _collection_id(base, base_tags)
                        out_tags.add(("list-index", cid))
                        ref_collection[lkey] = cid
                    content_key = _var_key(base)
                    if content_key in array_contents:
                        out_tags.update(array_contents[content_key])
                        source_ids = _tag_values(array_contents[content_key], "source")
                        if source_ids and (_has_kind(index_tags, "length") or _has_kind(index_tags, "median-index")):
                            out_tags.update({("median", source_id) for source_id in source_ids})
                    deps[lkey] = out_tags
                    ops[lkey] = set()
                    continue

                if ir_name in {"HighLevelCall", "LowLevelCall", "LibraryCall"}:
                    read_tags = self._read_tags(ir, deps)
                    destination = getattr(ir, "destination", None)
                    destination_tags = self._default_tags(destination, deps)
                    self._call_serial += 1
                    call_id = f"{fid}:call:{self._call_serial}"
                    out_tags = set(read_tags) | set(destination_tags)
                    if lkey and _is_numeric(lvar):
                        out_tags.add(("current", call_id))
                        result.current_call_count += 1
                    source_ids = _tag_values(out_tags, "list-index")
                    out_tags.update({("source", source_id) for source_id in source_ids})
                    if lkey:
                        deps[lkey] = out_tags
                        ops[lkey] = set()
                    target = getattr(ir, "function", None)
                    is_view = bool(getattr(target, "view", False) or getattr(target, "pure", False))
                    if target is None or not is_view:
                        result.side_effect_calls.append((_safe_name(target or ir), set(read_tags)))
                    continue

                if ir_name in {"InternalCall", "InternalDynamicCall"}:
                    target = _target_function(ir)
                    argument_vars = list(getattr(ir, "arguments", []) or [])
                    if target is not None:
                        inputs = {
                            index: self._default_tags(argument, deps)
                            for index, argument in enumerate(argument_vars)
                        }
                        child = self._eval(target, inputs, stack)
                        result.merge(child)
                        if lkey:
                            deps[lkey] = set(child.return_tags)
                            ops[lkey] = set()
                    elif lkey:
                        deps[lkey] = self._read_tags(ir, deps)
                        ops[lkey] = set()
                    continue

                if ir_name == "Binary":
                    left = getattr(ir, "variable_left", None)
                    right = getattr(ir, "variable_right", None)
                    left_tags = self._default_tags(left, deps)
                    right_tags = self._default_tags(right, deps)
                    binary_op = _binary_op(ir)
                    out_tags = set(left_tags) | set(right_tags)
                    out_ops = set(ops.get(_var_key(left), set())) | set(ops.get(_var_key(right), set()))
                    out_ops.add(binary_op)

                    if binary_op in {"SUBTRACTION", "DIVISION"}:
                        common_sources = _tag_values(left_tags, "source") & _tag_values(right_tags, "source")
                        out_tags.update({("spread", source_id) for source_id in common_sources})

                    if binary_op == "DIVISION":
                        for source_id in _tag_values(left_tags, "source"):
                            if source_id in _tag_values(right_tags, "length") or source_id in _tag_values(right_tags, "count"):
                                out_tags.add(("aggregate", f"mean:{source_id}"))
                                result.aggregates.append(
                                    AggregateFact(
                                        function_id=fid,
                                        function_name=_function_name(function),
                                        collection_id=source_id,
                                        kind="mean",
                                        evidence=f"source-derived sum divided by dynamic source count in `{ir}`",
                                    )
                                )
                        if _has_kind(left_tags, "history-blend"):
                            out_tags.add(("twap", fid))

                    if binary_op == "ADDITION":
                        if (
                            _has_kind(left_tags, "current") and _has_kind(right_tags, "state", "indexed-state")
                        ) or (
                            _has_kind(right_tags, "current") and _has_kind(left_tags, "state", "indexed-state")
                        ):
                            out_tags.add(("history-blend", fid))

                    if binary_op in {"MULTIPLICATION", "DIVISION"}:
                        left_maps = _tag_values(left_tags, "indexed-state")
                        right_maps = _tag_values(right_tags, "indexed-state")
                        if left_maps and _has_kind(right_tags, "numeric-param", "current", "aggregate", "factor-product"):
                            out_tags.update({("factor-product", mapping) for mapping in left_maps})
                        if right_maps and _has_kind(left_tags, "numeric-param", "current", "aggregate", "factor-product"):
                            out_tags.update({("factor-product", mapping) for mapping in right_maps})

                    if _is_comparison(binary_op):
                        fact = ConditionFact(
                            binary_op=binary_op,
                            left_tags=frozenset(left_tags),
                            right_tags=frozenset(right_tags),
                            left_constant=_int_constant(left),
                            right_constant=_int_constant(right),
                            evidence=str(ir),
                        )
                        comparisons[lkey] = fact
                        node_comparison_keys.append(lkey)
                    deps[lkey] = out_tags
                    ops[lkey] = out_ops
                    continue

                if ir_name in {"Assignment", "TypeConversion", "Unary", "Phi"}:
                    read_tags = self._read_tags(ir, deps)
                    if lkey:
                        deps[lkey] = set(read_tags)
                        ops[lkey] = set().union(*(ops.get(_var_key(read), set()) for read in _reads(ir)))
                        target_state = ref_state.get(lkey)
                        if target_state is None and type(lvar).__name__ == "StateVariable":
                            target_state = _state_key(lvar)
                        if target_state is not None:
                            result.state_writes.setdefault(target_state, set()).update(read_tags)
                        target_collection = ref_collection.get(lkey)
                        if target_collection is not None:
                            array_contents.setdefault(target_collection, set()).update(read_tags)
                    continue

                if ir_name == "Return":
                    result.return_tags.update(self._read_tags(ir, deps))
                    continue

                if lkey:
                    deps[lkey] = self._read_tags(ir, deps)
                    ops[lkey] = set().union(*(ops.get(_var_key(read), set()) for read in _reads(ir)))

            if _node_is_condition(node):
                emitted: set[ConditionFact] = set()
                for key in node_comparison_keys:
                    fact = comparisons.get(key)
                    if fact is not None and fact not in emitted:
                        result.conditions.append(fact)
                        emitted.add(fact)
                for ir in list(getattr(node, "irs", []) or []):
                    for read in _reads(ir):
                        fact = comparisons.get(_var_key(read))
                        if fact is not None and fact not in emitted:
                            result.conditions.append(fact)
                            emitted.add(fact)

        source_ids = _tag_values(result.return_tags, "median")
        for source_id in source_ids:
            result.return_tags.add(("aggregate", f"median:{source_id}"))
            result.aggregates.append(
                AggregateFact(
                    function_id=fid,
                    function_name=_function_name(function),
                    collection_id=source_id,
                    kind="median",
                    evidence="source-derived dynamic observation array returns an order statistic",
                )
            )
        return result

    def _read_tags(self, ir: Any, deps: dict[str, set[Tag]]) -> set[Tag]:
        tags: set[Tag] = set()
        for read in _reads(ir):
            tags.update(self._default_tags(read, deps))
        return tags


def _count_guard(condition: ConditionFact, collection_id: str) -> bool:
    left_has_length = ("length", collection_id) in condition.left_tags
    right_has_length = ("length", collection_id) in condition.right_tags
    op = condition.binary_op
    if left_has_length and condition.right_constant is not None:
        value = condition.right_constant
        return (op == "GREATER_EQUAL" and value >= 2) or (op == "GREATER" and value >= 1) or (
            op == "EQUAL" and value >= 2
        )
    if right_has_length and condition.left_constant is not None:
        value = condition.left_constant
        return (op == "LESS_EQUAL" and value >= 2) or (op == "LESS" and value >= 1) or (
            op == "EQUAL" and value >= 2
        )
    return False


def _divergence_guard(condition: ConditionFact, collection_id: str) -> bool:
    all_tags = set(condition.left_tags) | set(condition.right_tags)
    if ("spread", collection_id) in all_tags:
        return True
    return ("source", collection_id) in condition.left_tags and ("source", collection_id) in condition.right_tags


def _current_tags(tags: Iterable[Tag]) -> set[Tag]:
    return {tag for tag in tags if tag[0] in {"current", "source", "aggregate"}}


def _deviation_guard(condition: ConditionFact, price_write_targets: set[str]) -> bool:
    left_current = bool(_current_tags(condition.left_tags))
    right_current = bool(_current_tags(condition.right_tags))
    left_state = _tag_values(condition.left_tags, "state") | _tag_values(condition.left_tags, "indexed-state")
    right_state = _tag_values(condition.right_tags, "state") | _tag_values(condition.right_tags, "indexed-state")
    return (left_current and bool(right_state & price_write_targets)) or (
        right_current and bool(left_state & price_write_targets)
    )


def _delay_guard(condition: ConditionFact) -> bool:
    all_tags = set(condition.left_tags) | set(condition.right_tags)
    has_time = _has_kind(all_tags, "time")
    has_stored_time = _has_kind(all_tags, "state", "indexed-state")
    return has_time and has_stored_time and condition.binary_op in {"GREATER", "GREATER_EQUAL", "LESS", "LESS_EQUAL"}


def _depth_guard(condition: ConditionFact, factor_maps: set[str]) -> bool:
    left_factor_products = _tag_values(condition.left_tags, "factor-product")
    right_factor_products = _tag_values(condition.right_tags, "factor-product")
    left_maps = _tag_values(condition.left_tags, "indexed-state")
    right_maps = _tag_values(condition.right_tags, "indexed-state")
    if left_factor_products & factor_maps and bool(right_maps - factor_maps):
        return True
    if right_factor_products & factor_maps and bool(left_maps - factor_maps):
        return True
    all_maps = left_maps | right_maps
    return bool(all_maps & factor_maps) and bool(all_maps - factor_maps)


def _dedupe_facts(items: Iterable[AggregateFact]) -> list[AggregateFact]:
    output: list[AggregateFact] = []
    seen: set[tuple[str, str, str]] = set()
    for item in items:
        key = (item.function_id, item.collection_id, item.kind)
        if key not in seen:
            seen.add(key)
            output.append(item)
    return output


def _finding(
    rule: str,
    severity: str,
    function: Any,
    contract: Any,
    path: Path,
    evidence: str,
    guard_evidence: dict[str, bool],
) -> dict[str, Any]:
    why_by_rule = {
        "OQD-001": (
            "This dynamic price aggregation has neither a source-count guard nor a divergence "
            "guard, so too few or inconsistent reports can determine the aggregate."
        ),
        "OQD-002": (
            "This function uses a current price in a state-changing outcome without a prior-value "
            "or time guard, so one fresh observation can immediately change protocol state."
        ),
        "OQD-003": (
            "This collateral factor reaches borrowing capacity without a distinct depth, volume, "
            "or supply bound, so configured collateral value can exceed available market depth."
        ),
    }
    return {
        "rule_id": rule,
        "severity": severity,
        "file": _source_file(function, path),
        "contract": _safe_name(contract),
        "function": _function_name(function),
        "why": why_by_rule[rule],
        "evidence": evidence,
        "guards": guard_evidence,
    }


def _analyze_file(
    path: Path, solc: Path, display_path: str
) -> tuple[list[dict[str, Any]], dict[str, int], list[dict[str, str]]]:
    from slither.slither import Slither  # type: ignore[import-not-found]

    summary = {"contracts_scanned": 0, "functions_scanned": 0, "findings_emitted": 0}
    try:
        slither = Slither(str(path), solc=str(solc), disable_solc_warnings=True)
    except Exception as exc:
        return [], summary, [
            {
                "target": display_path,
                "message": f"Slither/solc could not parse target: {exc}".replace(
                    str(path), display_path
                ),
            }
        ]

    analyzer = FlowAnalyzer()
    findings: list[dict[str, Any]] = []
    seen_findings: set[tuple[str, str]] = set()

    for contract in slither.contracts:
        summary["contracts_scanned"] += 1
        for function in list(getattr(contract, "functions_declared", []) or []):
            if not getattr(function, "is_implemented", True):
                continue
            summary["functions_scanned"] += 1
            flow = analyzer.analyze(function)

            for aggregate in _dedupe_facts(flow.aggregates):
                if aggregate.function_id != _function_id(function):
                    continue
                has_count = any(_count_guard(condition, aggregate.collection_id) for condition in flow.conditions)
                has_divergence = any(
                    _divergence_guard(condition, aggregate.collection_id) for condition in flow.conditions
                )
                key = ("OQD-001", aggregate.function_id)
                if not has_count and not has_divergence and key not in seen_findings:
                    findings.append(
                        _finding(
                            "OQD-001",
                            "HIGH",
                            function,
                            contract,
                            path,
                            aggregate.evidence,
                            {"source_count_at_least_two": has_count, "cross_source_divergence": has_divergence},
                        )
                    )
                    seen_findings.add(key)

            visibility = str(getattr(function, "visibility", ""))
            externally_reachable = visibility in {"public", "external"}
            is_state_changing = not bool(getattr(function, "view", False) or getattr(function, "pure", False))
            price_write_targets = {
                state_key for state_key, tags in flow.state_writes.items() if _current_tags(tags)
            }
            current_in_conditions = any(
                _current_tags(set(condition.left_tags) | set(condition.right_tags)) for condition in flow.conditions
            )
            has_nonprice_effect = bool(flow.side_effect_calls) or len(flow.state_writes) > len(price_write_targets)
            has_deviation = any(_deviation_guard(condition, price_write_targets) for condition in flow.conditions)
            has_delay = any(_delay_guard(condition) for condition in flow.conditions)
            has_twap = _has_kind(flow.return_tags, "twap") or any(
                _has_kind(tags, "twap") for tags in flow.state_writes.values()
            )
            if (
                externally_reachable
                and is_state_changing
                and current_in_conditions
                and bool(price_write_targets)
                and has_nonprice_effect
                and not (has_deviation or has_delay or has_twap)
            ):
                key = ("OQD-002", _function_id(function))
                if key not in seen_findings:
                    findings.append(
                        _finding(
                            "OQD-002",
                            "HIGH",
                            function,
                            contract,
                            path,
                            "current external/aggregated value is stored and gates a state-changing same-flow outcome",
                            {
                                "deviation_vs_previous": has_deviation,
                                "twap_or_historical_observation": has_twap,
                                "liquidation_delay": has_delay,
                            },
                        )
                    )
                    seen_findings.add(key)

            factor_maps = _tag_values(flow.return_tags, "factor-product")
            factor_maps.update(
                mapping
                for tags in flow.state_writes.values()
                for mapping in _tag_values(tags, "factor-product")
            )
            has_depth = any(_depth_guard(condition, factor_maps) for condition in flow.conditions)
            capacity_sink = bool(_tag_values(flow.return_tags, "factor-product")) or any(
                _tag_values(tags, "factor-product") for tags in flow.state_writes.values()
            )
            if externally_reachable and capacity_sink and factor_maps and not has_depth:
                key = ("OQD-003", _function_id(function))
                if key not in seen_findings:
                    findings.append(
                        _finding(
                            "OQD-003",
                            "MEDIUM",
                            function,
                            contract,
                            path,
                            "per-asset indexed factor contributes to borrow-capacity arithmetic without a distinct indexed bound",
                            {"depth_volume_or_supply_cap": has_depth},
                        )
                    )
                    seen_findings.add(key)

    summary["findings_emitted"] = len(findings)
    return findings, summary, []


def _solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    if target.is_dir():
        return sorted(path for path in target.rglob("*.sol") if path.is_file())
    return []


def _relative_path(path: Path, target: Path) -> str:
    root = target if target.is_dir() else target.parent
    try:
        return path.relative_to(root).as_posix() or "."
    except ValueError:
        return path.name


def analyze(target: Path, solcs: list[Path]) -> dict[str, Any]:
    files = _solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    summary = {
        "files_scanned": len(files),
        "contracts_scanned": 0,
        "functions_scanned": 0,
        "findings_emitted": 0,
    }
    for path in files:
        display_path = _relative_path(path, target)
        source = path.read_text(encoding="utf-8", errors="replace")
        solc = _select_solc(source, solcs)
        if solc is None:
            errors.append(
                {
                    "target": display_path,
                    "message": "No compatible Solidity compiler was found; set OPENWATCH_SOLC to an executable or folder of solc binaries.",
                }
            )
            continue
        file_findings, file_summary, file_errors = _analyze_file(
            path, solc, display_path
        )
        findings.extend(file_findings)
        for error in file_errors:
            error["target"] = display_path
            error["message"] = str(error["message"]).replace(str(path), display_path)
            errors.append(error)
        for key in ("contracts_scanned", "functions_scanned"):
            summary[key] += file_summary[key]
    findings.sort(key=lambda item: (item["file"], item["contract"], item["function"], item["rule_id"]))
    summary["findings_emitted"] = len(findings)
    compiler_unavailable = any("OPENWATCH_SOLC" in error["message"] for error in errors)
    return {
        "schema": "openwatch.findings.v1",
        "detector": {"id": DETECTOR_ID, "substrate": SUBSTRATE, "rules": ["OQD-001", "OQD-002", "OQD-003"]},
        "status": (
            "review"
            if findings
            else "SOLC_UNAVAILABLE"
            if compiler_unavailable
            else "error"
            if errors
            else "pass"
        ),
        "findings": findings,
        "summary": summary,
        "errors": errors,
    }


def render_human(result: dict[str, Any]) -> str:
    lines = [
        f"{DETECTOR_ID}: {result['status']}",
        f"findings: {len(result['findings'])}",
        f"functions_scanned: {result['summary']['functions_scanned']}",
    ]
    for finding in result["findings"]:
        lines.append(
            f"- {finding['rule_id']} {finding['severity']} {finding['contract']}.{finding['function']} "
            f"({finding['file']}): {finding['evidence']}"
        )
    for error in result["errors"]:
        if isinstance(error, dict):
            lines.append(f"error {error['target']}: {error['message']}")
        else:
            lines.append(f"error: {error}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Detect Solidity oracle quorum and collateral-depth weaknesses.")
    parser.add_argument("target", help="Solidity file or directory to scan read-only")
    parser.add_argument("--enforce", action="store_true", help="Exit 1 for findings or scan errors")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", dest="format", action="store_const", const="json", default="json")
    output.add_argument("--human", dest="format", action="store_const", const="human")
    args = parser.parse_args()

    target = Path(args.target).resolve()
    blank_summary = {
        "files_scanned": 0,
        "contracts_scanned": 0,
        "functions_scanned": 0,
        "findings_emitted": 0,
    }
    base = {
        "schema": "openwatch.findings.v1",
        "detector": {"id": DETECTOR_ID, "substrate": SUBSTRATE, "rules": ["OQD-001", "OQD-002", "OQD-003"]},
        "findings": [],
        "summary": blank_summary,
    }
    if not target.exists():
        result = {**base, "status": "error", "errors": [f"Target does not exist: {args.target}."]}
    elif not _solidity_files(target):
        result = {**base, "status": "error", "errors": [f"No Solidity files were found under {args.target}."]}
    elif not _ensure_slither_python():
        result = {
            **base,
            "status": "SLITHER_UNAVAILABLE",
            "errors": [
                "No Python interpreter with Slither is available; set OPENWATCH_SLITHER_PYTHON or install slither-analyzer."
            ],
        }
    else:
        result = analyze(target, _find_solcs())
    result = display_paths(result, target, args.target)
    print(render_human(result) if args.format == "human" else json.dumps(result, indent=2, sort_keys=True))
    return 1 if args.enforce and (result["status"] != "pass" or result.get("findings")) else 0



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
