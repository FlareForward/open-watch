#!/usr/bin/env python3
"""Read-only detector for ERC-4626 live rate-as-oracle consumer risk.

The detector uses Slither IR def-use edges for the load-bearing predicate:
an ERC-4626 rate read must reach an oracle/collateral/borrow sink. Identifier
text is used only to classify known syntactic categories, not to prove flow.
"""

from __future__ import annotations

import argparse
import json
import os
import re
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
from dataclasses import dataclass
from pathlib import Path
from typing import Any


DETECTOR = "erc4626-rate-as-oracle-audit"
VULN_CLASS = "erc4626-rate-as-oracle"

RATE_CALL_NAMES = {
    "convertToAssets",
    "convertToShares",
    "previewRedeem",
    "previewMint",
    "pricePerShare",
    "getPricePerFullShare",
    "sharePrice",
}
TOTAL_ASSETS_NAMES = {"totalAssets"}
TOTAL_SUPPLY_NAMES = {"totalSupply"}
CHAINLINK_CALL_NAMES = {"latestAnswer", "latestRoundData"}

SINK_NAME_RE = re.compile(r"(?:price|rate|value|collateral|oracle|answer)", re.I)
SINK_FUNC_RE = re.compile(
    r"(?:^latestAnswer$|get.*price|getUnderlyingPrice|_?price|valueOf|getCollateralValue|collateralValue|oracle|answer|valuation|value)",
    re.I,
)
BORROW_SINK_RE = re.compile(
    r"(?:borrow|debt|liquidat|ltv|loan|healthFactor|collateralFactor|maxBorrow|creditLimit|solvency)",
    re.I,
)
GUARD_NAME_RE = re.compile(
    r"(?:\bTWAP\b|\btwap\b|\bEMA\b|\bema\b|cumulative|moving[_A-Za-z0-9]*Average|movingAverage|"
    r"clamp|bounded|bounds?|minRate|maxRate|lowerBound|upperBound|\bmin\b|\bmax\b|"
    r"updatedAt|stale|staleness|maxDelay|maxAge|heartbeat|snapshot|checkpoint)",
    re.I,
)

# Load-bearing invariant. The mutation proof flips this to False in place and
# confirms the anti-collapse fixtures fail, then restores it.
REQUIRE_DATAFLOW_REACHABILITY = True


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
            [str(path), "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ()
    for line in completed.stdout.splitlines():
        if "Version:" not in line:
            continue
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
                path.resolve()
                for path in root.glob(pattern)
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
        candidates.extend(
            _executable_solcs(home / ".solc-select" / "artifacts", ("solc-*/solc-*",))
        )
        candidates.extend(_executable_solcs(home / ".svm", ("*/solc-*",)))
        candidates.extend(
            _executable_solcs(
                home / "Library" / "Application Support" / "svm", ("*/solc-*",)
            )
        )
    unique = {path for path in candidates if len(_solc_version(path)) >= 3}
    return sorted(unique, key=lambda path: (_solc_version(path), _is_release_solc(path), str(path)))


def _pragma_constraint(source: str) -> str | None:
    marker = "pragma solidity"
    for line in source.splitlines():
        stripped = line.lstrip()
        if not stripped.startswith(marker):
            continue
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
        upper = (
            (requested[0] + 1, 0, 0)
            if requested[0] > 0
            else (0, requested[1] + 1, 0)
            if requested[1] > 0
            else (0, 0, requested[2] + 1)
        )
        return requested <= current < upper
    if comparison == "~":
        upper = (
            (requested[0] + 1, 0, 0)
            if count == 1
            else (requested[0], requested[1] + 1, 0)
        )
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
    eligible = [
        path
        for path in solcs
        if not constraint or _satisfies(_solc_version(path), constraint)
    ]
    if not eligible:
        return None
    releases = [path for path in eligible if _is_release_solc(path)]
    return max(releases or eligible, key=lambda path: (_solc_version(path), str(path)))


@dataclass(frozen=True)
class RateSource:
    file: str
    line: int
    function: str
    evidence: str


@dataclass(frozen=True)
class RateTaint:
    source: RateSource
    guarded: bool


@dataclass(frozen=True)
class SinkHit:
    source: RateSource
    sink_reason: str
    sink_evidence: str
    severity: str


def compact(text: str, limit: int = 500) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _safe_name(obj: Any) -> str:
    return str(getattr(obj, "name", obj))


def _function_name(function: Any) -> str:
    return _safe_name(function).split("(")[0]


def _full_function_name(function: Any) -> str:
    return str(getattr(function, "full_name", _safe_name(function)))


def _source_file(obj: Any, fallback: Path) -> str:
    source_mapping = getattr(obj, "source_mapping", None)
    filename = getattr(source_mapping, "filename", None)
    absolute = getattr(filename, "absolute", None)
    if absolute:
        return str(absolute)
    return str(fallback)


def _source_line(obj: Any, raw_text: str) -> int:
    source_mapping = getattr(obj, "source_mapping", None)
    lines = getattr(source_mapping, "lines", None)
    if lines:
        try:
            return int(lines[0])
        except (TypeError, ValueError):
            pass
    start = getattr(source_mapping, "start", None)
    if isinstance(start, int):
        return line_for(raw_text, start)
    return 1


def _source_text(obj: Any) -> str:
    source_mapping = getattr(obj, "source_mapping", None)
    content = getattr(source_mapping, "content", None)
    if content:
        return compact(str(content))
    expression = getattr(obj, "expression", None)
    if expression is not None:
        return compact(str(expression))
    return compact(str(obj))


def _var_key(obj: Any) -> str:
    return str(obj)


def _lvalue_key(ir: Any) -> str | None:
    lvalue = getattr(ir, "lvalue", None)
    if lvalue is None:
        return None
    return _var_key(lvalue)


def _read_keys(ir: Any) -> list[str]:
    reads = getattr(ir, "read", None)
    if reads is None:
        return []
    return [_var_key(item) for item in reads]


def _call_function(ir: Any) -> Any | None:
    function = getattr(ir, "function", None)
    if function is not None:
        return function
    if isinstance(ir, tuple) and len(ir) >= 2:
        return _call_function(ir[1])
    return None


def _call_name(ir: Any) -> str:
    function = _call_function(ir)
    if function is not None:
        return _function_name(function)
    text = str(ir)
    match = re.search(r"function:([A-Za-z_][A-Za-z0-9_]*)", text)
    if match:
        return match.group(1)
    match = re.search(r"(?:INTERNAL_CALL|LIBRARY_CALL),\s*[^.]+\.([A-Za-z_][A-Za-z0-9_]*)", text)
    if match:
        return match.group(1)
    return ""


def _is_rate_call(ir: Any) -> bool:
    return _call_name(ir) in RATE_CALL_NAMES


def _is_total_assets_call(ir: Any) -> bool:
    return _call_name(ir) in TOTAL_ASSETS_NAMES


def _is_total_supply_call(ir: Any) -> bool:
    return _call_name(ir) in TOTAL_SUPPLY_NAMES


def _is_chainlink_call(ir: Any) -> bool:
    return _call_name(ir) in CHAINLINK_CALL_NAMES


def _is_guard_transform(ir: Any, node: Any) -> bool:
    call_name = _call_name(ir)
    return bool(call_name and GUARD_NAME_RE.search(call_name))


def _is_guard_assertion(ir: Any, node: Any) -> bool:
    class_name = type(ir).__name__
    if class_name != "SolidityCall":
        return False
    call_name = _call_name(ir)
    if call_name not in {"require", "assert"}:
        return False
    return bool(GUARD_NAME_RE.search(_source_text(node)))


def _is_arithmetic(ir: Any) -> bool:
    class_name = type(ir).__name__
    if class_name in {"Binary", "Unary"}:
        return True
    text = str(ir)
    return "mulDiv" in text or any(token in text for token in ("(c)*", "(c)+", "(c)-", "(c)/"))


def _component_union(read_keys: list[str], components_by_symbol: dict[str, set[str]]) -> set[str]:
    components: set[str] = set()
    for key in read_keys:
        components.update(components_by_symbol.get(key, set()))
    return components


def _arg_components(ir: Any, index: int, components_by_symbol: dict[str, set[str]]) -> set[str]:
    args = list(getattr(ir, "arguments", []) or [])
    if index >= len(args):
        return set()
    return components_by_symbol.get(_var_key(args[index]), set())


def _is_hand_rolled_rate(ir: Any, read_keys: list[str], components_by_symbol: dict[str, set[str]]) -> bool:
    if "assets" not in _component_union(read_keys, components_by_symbol):
        return False
    if "supply" not in _component_union(read_keys, components_by_symbol):
        return False

    call_name = _call_name(ir)
    if call_name == "mulDiv":
        return "assets" in _arg_components(ir, 0, components_by_symbol) and "supply" in _arg_components(
            ir, 2, components_by_symbol
        )

    if type(ir).__name__ != "Binary":
        return False
    binary_op = str(getattr(ir, "type", "")) or str(ir)
    if "/" not in binary_op and "DIVISION" not in binary_op.upper():
        return False
    left = getattr(ir, "variable_left", None)
    right = getattr(ir, "variable_right", None)
    left_components = components_by_symbol.get(_var_key(left), set()) if left is not None else set()
    right_components = components_by_symbol.get(_var_key(right), set()) if right is not None else set()
    return "assets" in left_components and "supply" in right_components


def _merge_taints(taints: list[RateTaint]) -> list[RateTaint]:
    by_source: dict[RateSource, bool] = {}
    for taint in taints:
        current = by_source.get(taint.source)
        by_source[taint.source] = taint.guarded if current is None else current and taint.guarded
    return [RateTaint(source, guarded) for source, guarded in by_source.items()]


def _taints_for_reads(read_keys: list[str], taints_by_symbol: dict[str, list[RateTaint]]) -> list[RateTaint]:
    taints: list[RateTaint] = []
    for key in read_keys:
        taints.extend(taints_by_symbol.get(key, []))
    return _merge_taints(taints)


def _is_return_ir(ir: Any) -> bool:
    return type(ir).__name__ == "Return"


def _return_sink_reason(function: Any) -> str | None:
    function_name = _function_name(function)
    if SINK_FUNC_RE.search(function_name):
        return f"vault rate returned from sink-like function `{function_name}`"
    if BORROW_SINK_RE.search(function_name):
        return f"vault rate returned from borrow/liquidation/LTV function `{function_name}`"
    return None


def _is_state_variable(obj: Any) -> bool:
    return type(obj).__name__ == "StateVariable"


def _state_variable_from_lvalue(obj: Any) -> Any | None:
    if obj is None:
        return None
    if _is_state_variable(obj):
        return obj
    for attr in ("points_to_origin", "points_to", "origin"):
        target = getattr(obj, attr, None)
        if target is not None and _is_state_variable(target):
            return target
    return None


def _state_sink_reason(ir: Any, function: Any) -> str | None:
    state_var = _state_variable_from_lvalue(getattr(ir, "lvalue", None))
    if state_var is not None and SINK_NAME_RE.search(_safe_name(state_var)):
        return f"vault rate written to sink-like state variable `{_safe_name(state_var)}`"
    return None


def _borrow_compute_reason(ir: Any, function: Any) -> str | None:
    function_name = _function_name(function)
    if not BORROW_SINK_RE.search(function_name):
        return None
    if not _is_arithmetic(ir):
        return None
    return f"vault rate used in borrow/liquidation/LTV computation `{function_name}`"


class FunctionAnalyzer:
    def __init__(
        self,
        file_path: Path,
        raw_text: str,
        contract: Any,
        function: Any,
        return_summaries: dict[str, list[RateTaint]],
        initial_taints: dict[str, list[RateTaint]] | None = None,
        depth: int = 0,
    ):
        self.file_path = file_path
        self.raw_text = raw_text
        self.contract = contract
        self.function = function
        self.return_summaries = return_summaries
        self.rate_taints: dict[str, list[RateTaint]] = {
            key: _merge_taints(value) for key, value in (initial_taints or {}).items()
        }
        self.components_by_symbol: dict[str, set[str]] = {}
        self.feed_symbols: set[str] = set()
        self.combined_chainlink_sources: set[RateSource] = set()
        self.guarded_sources: set[RateSource] = set()
        self.findings: list[SinkHit] = []
        self.return_taints: list[RateTaint] = []
        self.reported_sources: set[RateSource] = set()
        self.depth = depth

    def analyze(self) -> tuple[list[SinkHit], list[RateTaint]]:
        for node in getattr(self.function, "nodes", []):
            for ir in getattr(node, "irs", []):
                self._process_ir(ir, node)
        return self.findings, _merge_taints(self.return_taints)

    def _new_source(self, node: Any) -> RateSource:
        return RateSource(
            file=_source_file(node, self.file_path),
            line=_source_line(node, self.raw_text),
            function=_function_name(self.function),
            evidence=_source_text(node),
        )

    def _process_ir(self, ir: Any, node: Any) -> None:
        read_keys = _read_keys(ir)
        incoming_taints = _taints_for_reads(read_keys, self.rate_taints)
        reads_feed = any(key in self.feed_symbols for key in read_keys)
        lvalue_key = _lvalue_key(ir)
        produced_taints: list[RateTaint] = []

        if incoming_taints and _is_arithmetic(ir) and reads_feed:
            self.combined_chainlink_sources.update(taint.source for taint in incoming_taints)

        if incoming_taints and _is_guard_assertion(ir, node):
            self.guarded_sources.update(taint.source for taint in incoming_taints)

        if incoming_taints:
            self._record_sink_if_any(ir, node, incoming_taints)

        if lvalue_key is not None:
            if _is_chainlink_call(ir) or reads_feed:
                self.feed_symbols.add(lvalue_key)
            else:
                self.feed_symbols.discard(lvalue_key)

        component_union = _component_union(read_keys, self.components_by_symbol)
        if _is_total_assets_call(ir) and lvalue_key is not None:
            self.components_by_symbol[lvalue_key] = {"assets"}
        elif _is_total_supply_call(ir) and lvalue_key is not None:
            self.components_by_symbol[lvalue_key] = {"supply"}
        elif lvalue_key is not None and component_union:
            self.components_by_symbol[lvalue_key] = set(component_union)
        elif lvalue_key is not None and lvalue_key in self.components_by_symbol:
            del self.components_by_symbol[lvalue_key]

        if lvalue_key is not None and _is_rate_call(ir):
            produced_taints = [RateTaint(self._new_source(node), False)]
            self._legacy_no_dataflow_probe(node)

        if lvalue_key is not None and _is_hand_rolled_rate(ir, read_keys, self.components_by_symbol):
            produced_taints = [RateTaint(self._new_source(node), _is_guard_transform(ir, node))]
            self._legacy_no_dataflow_probe(node)

        if type(ir).__name__ == "InternalCall":
            self._record_internal_argument_sinks(ir)
            summary = self._internal_return_summary(ir)
            if lvalue_key is not None and summary:
                produced_taints = [*produced_taints, *summary]

        if lvalue_key is not None and incoming_taints:
            guarded = _is_guard_transform(ir, node)
            produced_taints = [
                *produced_taints,
                *[
                    RateTaint(taint.source, taint.guarded or guarded or taint.source in self.guarded_sources)
                    for taint in incoming_taints
                ],
            ]

        if lvalue_key is not None:
            if produced_taints:
                self.rate_taints[lvalue_key] = _merge_taints(produced_taints)
            elif lvalue_key in self.rate_taints:
                del self.rate_taints[lvalue_key]

        if incoming_taints and _is_return_ir(ir):
            returned = [
                RateTaint(taint.source, taint.guarded or taint.source in self.guarded_sources)
                for taint in incoming_taints
            ]
            self.return_taints.extend(returned)

    def _record_internal_argument_sinks(self, ir: Any) -> None:
        if self.depth >= 2:
            return
        callee = _call_function(ir)
        if callee is None or callee is self.function:
            return
        args = list(getattr(ir, "arguments", []) or [])
        params = list(getattr(callee, "parameters", []) or [])
        initial: dict[str, list[RateTaint]] = {}
        for arg, param in zip(args, params):
            arg_taints = self.rate_taints.get(_var_key(arg), [])
            if arg_taints:
                initial[_var_key(param)] = arg_taints
        if not initial:
            return
        analyzer = FunctionAnalyzer(
            self.file_path,
            self.raw_text,
            self.contract,
            callee,
            self.return_summaries,
            initial_taints=initial,
            depth=self.depth + 1,
        )
        hits, _ = analyzer.analyze()
        for hit in hits:
            if hit.source in self.reported_sources:
                continue
            self.reported_sources.add(hit.source)
            self.findings.append(hit)

    def _internal_return_summary(self, ir: Any) -> list[RateTaint]:
        function = _call_function(ir)
        if function is None:
            return []
        keys = {_full_function_name(function), _function_name(function)}
        summary: list[RateTaint] = []
        for key in keys:
            summary.extend(self.return_summaries.get(key, []))
        return _merge_taints(summary)

    def _record_sink_if_any(self, ir: Any, node: Any, incoming_taints: list[RateTaint]) -> None:
        sink_reason: str | None = None
        if _is_return_ir(ir):
            sink_reason = _return_sink_reason(self.function)
        if sink_reason is None:
            sink_reason = _state_sink_reason(ir, self.function)
        if sink_reason is None:
            sink_reason = _borrow_compute_reason(ir, self.function)
        if sink_reason is None:
            return

        for taint in incoming_taints:
            guarded = taint.guarded or taint.source in self.guarded_sources
            if guarded or taint.source in self.reported_sources:
                continue
            self.reported_sources.add(taint.source)
            severity = "CRITICAL" if taint.source in self.combined_chainlink_sources else "HIGH"
            self.findings.append(SinkHit(taint.source, sink_reason, _source_text(node), severity))

    def _legacy_no_dataflow_probe(self, node: Any) -> None:
        if REQUIRE_DATAFLOW_REACHABILITY:
            return
        body_text = "\n".join(_source_text(item) for item in getattr(self.function, "nodes", []))
        if not SINK_NAME_RE.search(body_text) and not SINK_FUNC_RE.search(_function_name(self.function)):
            return
        source = self._new_source(node)
        if source in self.reported_sources:
            return
        self.reported_sources.add(source)
        self.findings.append(
            SinkHit(
                source=source,
                sink_reason="vault rate read appears near sink-like identifier without IR reachability",
                sink_evidence=_source_text(node),
                severity="HIGH",
            )
        )


def _iter_solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    files: list[Path] = []
    for root, dirs, names in os.walk(target):
        dirs[:] = [name for name in dirs if name not in {".git", "node_modules", "out", "cache", "artifacts", "broadcast"}]
        for name in names:
            if name.endswith(".sol"):
                files.append(Path(root) / name)
    return sorted(files)


def _summary(findings: list[dict[str, Any]], files_scanned: int) -> dict[str, int]:
    summary = {"files_scanned": files_scanned, "findings": len(findings), "CRITICAL": 0, "HIGH": 0}
    for finding in findings:
        severity = str(finding.get("severity", ""))
        if severity in {"CRITICAL", "HIGH"}:
            summary[severity] += 1
    return summary


def _build_finding(hit: SinkHit, index: int) -> dict[str, Any]:
    return {
        "id": f"ERC4626-RATE-AS-ORACLE-{index:03d}",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "severity": hit.severity,
        "title": "Live ERC-4626 vault rate used as oracle or collateral value without guard",
        "file": hit.source.file,
        "line": hit.source.line,
        "function": hit.source.function,
        "sink": hit.sink_reason,
        "evidence": hit.source.evidence,
        "sink_evidence": hit.sink_evidence,
        "guard_absent": True,
    }


def _scan_file(
    path: Path, solc: Path, display_path: str
) -> tuple[list[dict[str, Any]], list[str]]:
    from slither.exceptions import SlitherError  # type: ignore[import-not-found]
    from slither.slither import Slither  # type: ignore[import-not-found]

    raw_text = path.read_text(encoding="utf-8", errors="replace")
    try:
        slither = Slither(str(path), solc=str(solc), disable_solc_warnings=True)
    except (SlitherError, Exception) as exc:
        return [], [f"{display_path}: {exc}".replace(str(path), display_path)]

    return_summaries: dict[str, list[RateTaint]] = {}
    for contract in slither.contracts:
        for function in getattr(contract, "functions_declared", []):
            analyzer = FunctionAnalyzer(path, raw_text, contract, function, return_summaries)
            _, returned = analyzer.analyze()
            if returned:
                return_summaries[_full_function_name(function)] = returned
                return_summaries[_function_name(function)] = returned

    hits: list[SinkHit] = []
    for contract in slither.contracts:
        for function in getattr(contract, "functions_declared", []):
            analyzer = FunctionAnalyzer(path, raw_text, contract, function, return_summaries)
            function_hits, _ = analyzer.analyze()
            hits.extend(function_hits)

    findings = [_build_finding(hit, index + 1) for index, hit in enumerate(hits)]
    return findings, []


def analyze(target: Path, solcs: list[Path]) -> dict[str, Any]:
    files = _iter_solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    for file_path in files:
        root = target if target.is_dir() else target.parent
        display_path = file_path.relative_to(root).as_posix()
        source = file_path.read_text(encoding="utf-8", errors="replace")
        solc = _select_solc(source, solcs)
        if solc is None:
            errors.append(
                f"No compatible Solidity compiler was found for {display_path}; set OPENWATCH_SOLC to an executable or folder of solc binaries."
            )
            continue
        file_findings, file_errors = _scan_file(file_path, solc, display_path)
        findings.extend(file_findings)
        errors.extend(error.replace(str(file_path), display_path) for error in file_errors)

    compiler_unavailable = any("OPENWATCH_SOLC" in error for error in errors)
    return {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "target": str(target),
        "status": (
            "review-needed"
            if findings
            else "SOLC_UNAVAILABLE"
            if compiler_unavailable
            else "error"
            if errors
            else "pass"
        ),
        "summary": _summary(findings, len(files)),
        "findings": findings,
        "errors": errors,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity .sol file or directory to scan")
    parser.add_argument("--json", action="store_true", help="Retained as a no-op for compatibility")
    parser.add_argument("--enforce", action="store_true", help="Exit 1 for findings or scan errors")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        result = {
            "schema": "openwatch.findings.v1",
            "detector": DETECTOR,
            "status": "error",
            "findings": [],
            "errors": [f"Target does not exist: {args.target}."],
        }
    elif not _iter_solidity_files(target):
        result = {
            "schema": "openwatch.findings.v1",
            "detector": DETECTOR,
            "status": "error",
            "findings": [],
            "errors": [f"No Solidity files were found under {args.target}."],
        }
    elif not _ensure_slither_python():
        result = {
            "schema": "openwatch.findings.v1",
            "detector": DETECTOR,
            "status": "SLITHER_UNAVAILABLE",
            "findings": [],
            "errors": [
                "No Python interpreter with Slither is available; set OPENWATCH_SLITHER_PYTHON or install slither-analyzer."
            ],
        }
    else:
        result = analyze(target, _find_solcs())
    result = display_paths(result, target, args.target)
    print(json.dumps(result, indent=2, sort_keys=True))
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
    raise SystemExit(main(sys.argv[1:]))
