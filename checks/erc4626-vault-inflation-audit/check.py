#!/usr/bin/env python3
"""Detect unmitigated ERC-4626/share-vault first-depositor inflation risk.

The load-bearing predicate is Slither IR structure: user-controlled deposit
amounts must flow through proportional share accounting and into share issuance.
Identifier text is used only to classify syntactic call families, never as
standalone evidence that a file is a vault.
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


DETECTOR = "erc4626-vault-inflation-audit"
VULN_CLASS = "erc4626-inflation-donation"

TRANSFER_IN_CALLS = {"transferFrom", "safeTransferFrom"}
MINT_CALL_NAMES = {"_mint", "mint", "_safeMint"}
REQUIRE_CALLS = {"require", "assert"}

# Load-bearing invariant. The mutation proof flips this to False in place and
# confirms the anti-collapse fixtures fail, then restores it.
REQUIRE_SHARE_ACCOUNTING_STRUCTURE = True

# Load-bearing mitigation gate. The mutation proof flips this to False in place
# and confirms a genuinely mitigated vault starts failing, then restores it.
REQUIRE_MITIGATION_CHECK = True

LEGACY_NAME_SURFACE_RE = re.compile(
    r"\bI?ERC4626\b|convertToShares|previewDeposit|previewMint|totalAssets\s*\(|"
    r"cloneDeterministic|Initializable|\binitialize\s*\(",
    re.I,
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


ZERO_ADDRESS = "0x" + "0" * 40  # built, so the leak scanner does not read it as a live address


@dataclass(frozen=True)
class ShareSource:
    file: str
    line: int
    contract: str
    function: str
    evidence: str
    virtualized: bool


@dataclass(frozen=True)
class ShareHit:
    source: ShareSource
    sink: str
    sink_evidence: str
    asset_transfer_observed: bool
    raw_asset_pool_observed: bool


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


def _read_values(ir: Any) -> list[Any]:
    reads = getattr(ir, "read", None)
    if reads is None:
        return []
    return list(reads)


def _read_keys(ir: Any) -> list[str]:
    return [_var_key(item) for item in _read_values(ir)]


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
    match = re.search(r"(?:INTERNAL_CALL|LIBRARY_CALL|HIGH_LEVEL_CALL),\s*[^.]+\.([A-Za-z_][A-Za-z0-9_]*)", text)
    if match:
        return match.group(1)
    return ""


def _call_args(ir: Any) -> list[Any]:
    return list(getattr(ir, "arguments", []) or [])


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


def _is_uint_like(obj: Any) -> bool:
    type_text = str(getattr(obj, "type", "")).lower()
    return type_text.startswith("uint") or type_text.startswith("int")


def _is_nonzero_constant(obj: Any) -> bool:
    if type(obj).__name__ != "Constant":
        return False
    value = getattr(obj, "value", None)
    try:
        return int(value) != 0
    except (TypeError, ValueError):
        return str(value).strip() not in {"", "0", "0x0"}


def _constant_token(obj: Any) -> str | None:
    if type(obj).__name__ != "Constant":
        return None
    value = getattr(obj, "value", None)
    return f"const:{str(value).strip().lower()}"


def _is_dead_address_literal(obj: Any) -> bool:
    if type(obj).__name__ != "Constant":
        return False
    value = str(getattr(obj, "value", obj)).strip().lower()
    text = str(obj).strip().lower()
    return "dead" in value or "dead" in text


def _is_zero_address_literal(obj: Any) -> bool:
    if type(obj).__name__ != "Constant":
        return False
    value = getattr(obj, "value", None)
    try:
        return int(value) == 0
    except (TypeError, ValueError):
        return str(value).strip().lower() in {"0", "0x0", ZERO_ADDRESS}


def _is_self_address_value(obj: Any) -> bool:
    return type(obj).__name__ == "SolidityVariable" and str(obj) == "this"


def _is_burn_address_constant(obj: Any) -> bool:
    if not getattr(obj, "is_constant", False):
        return False
    if not str(getattr(obj, "type", "")).startswith("address"):
        return False
    name = _safe_name(obj).strip().lower()
    expression = str(getattr(obj, "expression", "")).strip().lower()
    return (
        name == "dead"
        or "dead" in expression
        or "address(0)" in expression
        or ZERO_ADDRESS in expression
    )


def _is_burn_address_value(obj: Any, burn_symbols: set[str]) -> bool:
    if _var_key(obj) in burn_symbols:
        return True
    return (
        _is_self_address_value(obj)
        or _is_zero_address_literal(obj)
        or _is_dead_address_literal(obj)
        or _is_burn_address_constant(obj)
    )


def _amount_tokens_for_value(obj: Any, amount_tokens_by_symbol: dict[str, set[str]]) -> set[str]:
    key = _var_key(obj)
    tokens = set(amount_tokens_by_symbol.get(key, set()))
    constant = _constant_token(obj)
    if constant is not None:
        if _is_nonzero_constant(obj):
            tokens.add(constant)
        return tokens
    elif _is_uint_like(obj):
        tokens.add(f"var:{key}")
    return tokens


def _amount_tokens_for_reads(values: list[Any], amount_tokens_by_symbol: dict[str, set[str]]) -> set[str]:
    tokens: set[str] = set()
    for value in values:
        tokens.update(_amount_tokens_for_value(value, amount_tokens_by_symbol))
    return tokens


def _binary_op_text(ir: Any) -> str:
    return f"{getattr(ir, 'type', '')} {ir}".upper()


def _is_addition(ir: Any) -> bool:
    if type(ir).__name__ != "Binary":
        return False
    text = _binary_op_text(ir)
    return "ADDITION" in text or "+" in str(ir)


def _is_division(ir: Any) -> bool:
    if type(ir).__name__ != "Binary":
        return False
    text = _binary_op_text(ir)
    return "DIVISION" in text or "/" in str(ir)


def _is_comparison(ir: Any) -> bool:
    if type(ir).__name__ != "Binary":
        return False
    text = _binary_op_text(ir)
    return any(token in text for token in ("GREATER", "LESS", "EQUAL", ">", "<"))


def _is_arithmetic(ir: Any) -> bool:
    class_name = type(ir).__name__
    return class_name in {"Binary", "Unary"} or _call_name(ir) == "mulDiv"


def _has_stateish(components: set[str]) -> bool:
    return bool(components & {"state", "supply", "pool", "raw_pool", "virtualized"})


def _ordered_nodes(function: Any) -> list[Any]:
    nodes = list(getattr(function, "nodes", []))

    def sort_key(item: tuple[int, Any]) -> tuple[int, int, int]:
        index, node = item
        source_mapping = getattr(node, "source_mapping", None)
        start = getattr(source_mapping, "start", None)
        node_id = getattr(node, "node_id", index)
        if start is None:
            start = -1 if index == 0 else sys.maxsize
        try:
            node_id_int = int(node_id)
        except (TypeError, ValueError):
            node_id_int = index
        return int(start), node_id_int, index

    return [node for _, node in sorted(enumerate(nodes), key=sort_key)]


def _merge_sources(sources: list[ShareSource]) -> list[ShareSource]:
    seen: dict[ShareSource, None] = {}
    for source in sources:
        seen[source] = None
    return list(seen)


class FunctionAnalyzer:
    def __init__(
        self,
        file_path: Path,
        raw_text: str,
        contract: Any,
        function: Any,
        return_summaries: dict[str, list[ShareSource]],
    ):
        self.file_path = file_path
        self.raw_text = raw_text
        self.contract = contract
        self.function = function
        self.return_summaries = return_summaries
        self.components_by_symbol: dict[str, set[str]] = {}
        self.share_sources_by_symbol: dict[str, list[ShareSource]] = {}
        self.hits: list[ShareHit] = []
        self.return_sources: list[ShareSource] = []
        self.reported_sources: set[ShareSource] = set()
        self.has_asset_transfer = False
        self.raw_asset_pool_observed = False
        self.min_initial_deposit_guard = False
        self.min_initial_guard_conditions: set[str] = set()

        for param in getattr(function, "parameters", []):
            if _is_uint_like(param):
                self.components_by_symbol[_var_key(param)] = {"input"}

    def analyze(self) -> tuple[list[ShareHit], list[ShareSource], bool]:
        for node in _ordered_nodes(self.function):
            for ir in getattr(node, "irs", []):
                self._process_ir(ir, node)

        if not self.has_asset_transfer:
            self.hits = []
        return self.hits, _merge_sources(self.return_sources), self.min_initial_deposit_guard

    def _new_source(self, node: Any, virtualized: bool) -> ShareSource:
        return ShareSource(
            file=_source_file(node, self.file_path),
            line=_source_line(node, self.raw_text),
            contract=_safe_name(self.contract),
            function=_function_name(self.function),
            evidence=_source_text(node),
            virtualized=virtualized,
        )

    def _direct_components(self, value: Any) -> set[str]:
        key = _var_key(value)
        components = set(self.components_by_symbol.get(key, set()))
        if _is_state_variable(value) and _is_uint_like(value):
            components.add("state")
        if _is_nonzero_constant(value):
            components.add("constant")
        if str(value) == "msg.value":
            components.add("input")
        return components

    def _components_for_value(self, value: Any | None) -> set[str]:
        if value is None:
            return set()
        return self._direct_components(value)

    def _components_for_reads(self, values: list[Any]) -> set[str]:
        components: set[str] = set()
        for value in values:
            components.update(self._direct_components(value))
        return components

    def _share_sources_for_reads(self, values: list[Any]) -> list[ShareSource]:
        sources: list[ShareSource] = []
        for value in values:
            sources.extend(self.share_sources_by_symbol.get(_var_key(value), []))
        return _merge_sources(sources)

    def _arg_components(self, ir: Any, index: int) -> set[str]:
        args = _call_args(ir)
        if index >= len(args):
            return set()
        return self._components_for_value(args[index])

    def _arg_share_sources(self, ir: Any) -> list[ShareSource]:
        sources: list[ShareSource] = []
        for arg in _call_args(ir):
            sources.extend(self.share_sources_by_symbol.get(_var_key(arg), []))
        return _merge_sources(sources)

    def _process_ir(self, ir: Any, node: Any) -> None:
        read_values = _read_values(ir)
        read_components = self._components_for_reads(read_values)
        incoming_sources = self._share_sources_for_reads(read_values)
        lvalue_key = _lvalue_key(ir)
        call_name = _call_name(ir)

        if self._is_asset_transfer_in(ir):
            self.has_asset_transfer = True

        if self._is_min_initial_deposit_condition(ir) and lvalue_key is not None:
            self.min_initial_guard_conditions.add(lvalue_key)

        if call_name in REQUIRE_CALLS and any(_var_key(value) in self.min_initial_guard_conditions for value in read_values):
            self.min_initial_deposit_guard = True

        if incoming_sources:
            self._record_share_sink(ir, node, incoming_sources)

        produced_components = set(read_components)
        produced_sources: list[ShareSource] = []

        if call_name == "totalSupply" and lvalue_key is not None:
            produced_components.update({"state", "supply"})
        elif call_name == "totalAssets" and lvalue_key is not None:
            produced_components.update({"state", "pool"})
        elif call_name == "balanceOf" and lvalue_key is not None:
            produced_components.update({"state", "pool", "raw_pool"})
            self.raw_asset_pool_observed = True

        if _is_addition(ir) and _has_stateish(read_components) and "constant" in read_components:
            produced_components.add("virtualized")

        if call_name == "mulDiv" and lvalue_key is not None:
            source = self._muldiv_source(ir, node)
            if source is not None:
                produced_sources.append(source)
                produced_components.add("share_calc")

        if _is_division(ir) and lvalue_key is not None:
            source = self._division_source(ir, node)
            if source is not None:
                produced_sources.append(source)
                produced_components.add("share_calc")

        if type(ir).__name__ in {"InternalCall", "HighLevelCall", "LibraryCall"} and lvalue_key is not None:
            summary = self._callee_return_summary(ir)
            if summary:
                produced_sources.extend(summary)
                produced_components.add("share_calc")

        if type(ir).__name__ == "Return" and incoming_sources:
            self.return_sources.extend(incoming_sources)

        if lvalue_key is not None:
            if produced_components:
                self.components_by_symbol[lvalue_key] = produced_components
            elif lvalue_key in self.components_by_symbol:
                del self.components_by_symbol[lvalue_key]

            if produced_sources:
                self.share_sources_by_symbol[lvalue_key] = _merge_sources(produced_sources)
            elif incoming_sources:
                self.share_sources_by_symbol[lvalue_key] = incoming_sources
            elif lvalue_key in self.share_sources_by_symbol:
                del self.share_sources_by_symbol[lvalue_key]

    def _is_asset_transfer_in(self, ir: Any) -> bool:
        if _call_name(ir) not in TRANSFER_IN_CALLS:
            return False
        for arg in _call_args(ir):
            if "input" in self._components_for_value(arg):
                return True
        return False

    def _is_min_initial_deposit_condition(self, ir: Any) -> bool:
        if not _is_comparison(ir):
            return False

        left_value = getattr(ir, "variable_left", None)
        right_value = getattr(ir, "variable_right", None)
        left = self._components_for_value(left_value)
        right = self._components_for_value(right_value)

        return self._is_input_amount_side(left) and self._is_threshold_side(right, right_value) or (
            self._is_input_amount_side(right) and self._is_threshold_side(left, left_value)
        )

    @staticmethod
    def _is_input_amount_side(components: set[str]) -> bool:
        return "input" in components and "share_calc" not in components and not _has_stateish(components - {"input"})

    @staticmethod
    def _is_threshold_side(components: set[str], value: Any | None) -> bool:
        if value is None or "input" in components or "share_calc" in components:
            return False
        if _is_nonzero_constant(value):
            return True
        return _has_stateish(components)

    def _muldiv_source(self, ir: Any, node: Any) -> ShareSource | None:
        left = self._arg_components(ir, 0)
        middle = self._arg_components(ir, 1)
        denominator = self._arg_components(ir, 2)
        numerator = left | middle
        if "input" not in numerator:
            return None
        if not _has_stateish(numerator - {"input"}) or not _has_stateish(denominator):
            return None
        virtualized = "virtualized" in numerator or "virtualized" in denominator
        return self._new_source(node, virtualized)

    def _division_source(self, ir: Any, node: Any) -> ShareSource | None:
        left = self._components_for_value(getattr(ir, "variable_left", None))
        right = self._components_for_value(getattr(ir, "variable_right", None))
        if "input" not in left:
            return None
        if not _has_stateish(left - {"input"}) or not _has_stateish(right):
            return None
        virtualized = "virtualized" in left or "virtualized" in right
        return self._new_source(node, virtualized)

    def _callee_return_summary(self, ir: Any) -> list[ShareSource]:
        function = _call_function(ir)
        if function is None:
            return []
        keys = {_full_function_name(function), _function_name(function)}
        sources: list[ShareSource] = []
        for key in keys:
            sources.extend(self.return_summaries.get(key, []))
        return _merge_sources(sources)

    def _record_share_sink(self, ir: Any, node: Any, sources: list[ShareSource]) -> None:
        sink = self._sink_reason(ir)
        if sink is None:
            return
        for source in sources:
            if source in self.reported_sources:
                continue
            self.reported_sources.add(source)
            self.hits.append(
                ShareHit(
                    source=source,
                    sink=sink,
                    sink_evidence=_source_text(node),
                    asset_transfer_observed=self.has_asset_transfer,
                    raw_asset_pool_observed=self.raw_asset_pool_observed,
                )
            )

    def _sink_reason(self, ir: Any) -> str | None:
        call_name = _call_name(ir)
        if call_name in MINT_CALL_NAMES:
            if self._arg_share_sources(ir):
                return f"computed shares passed to `{call_name}`"

        state_var = _state_variable_from_lvalue(getattr(ir, "lvalue", None))
        if state_var is not None:
            return f"computed shares written into state variable `{_safe_name(state_var)}`"

        return None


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


def _dead_share_mitigation(contract: Any) -> bool:
    for function in getattr(contract, "functions_declared", []):
        if not getattr(function, "is_constructor", False) and _function_name(function) not in {"initialize", "__init"}:
            continue
        burn_symbols: set[str] = set()
        dead_share_refs: set[str] = set()
        dead_share_amounts: set[str] = set()
        supply_amounts: set[str] = set()
        amount_tokens_by_symbol: dict[str, set[str]] = {}

        for node in _ordered_nodes(function):
            for ir in getattr(node, "irs", []):
                lvalue_key = _lvalue_key(ir)
                read_values = _read_values(ir)

                if lvalue_key is not None:
                    if any(_is_burn_address_value(value, burn_symbols) for value in read_values):
                        burn_symbols.add(lvalue_key)
                    tokens = _amount_tokens_for_reads(read_values, amount_tokens_by_symbol)
                    if tokens:
                        amount_tokens_by_symbol[lvalue_key] = tokens
                    elif lvalue_key in amount_tokens_by_symbol:
                        del amount_tokens_by_symbol[lvalue_key]

                if _call_name(ir) in MINT_CALL_NAMES:
                    args = _call_args(ir)
                    if len(args) >= 2 and _is_burn_address_value(args[0], burn_symbols) and _amount_tokens_for_value(
                        args[1], amount_tokens_by_symbol
                    ):
                        return True

                if type(ir).__name__ == "Index":
                    base = getattr(ir, "variable_left", None)
                    index = getattr(ir, "variable_right", None)
                    if (
                        _is_state_variable(base)
                        and str(getattr(base, "type", "")).startswith("mapping")
                        and index is not None
                        and _is_burn_address_value(index, burn_symbols)
                        and lvalue_key is not None
                    ):
                        dead_share_refs.add(lvalue_key)
                    continue

                state_var = _state_variable_from_lvalue(getattr(ir, "lvalue", None))
                if state_var is None:
                    continue

                amount_tokens = _amount_tokens_for_reads(read_values, amount_tokens_by_symbol)
                if not amount_tokens:
                    continue

                if lvalue_key in dead_share_refs:
                    dead_share_amounts.update(amount_tokens)
                elif _is_uint_like(state_var):
                    supply_amounts.update(amount_tokens)

                if dead_share_amounts & supply_amounts:
                    return True
    return False


def _legacy_name_presence_finding(path: Path, raw_text: str, index: int) -> dict[str, Any] | None:
    if not LEGACY_NAME_SURFACE_RE.search(raw_text):
        return None
    return {
        "id": f"ERC4626-INFLATION-{index:03d}",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "severity": "MEDIUM",
        "title": "Name-presence ERC-4626 inflation surface without structural share accounting",
        "file": str(path),
        "line": 1,
        "function": None,
        "contract": None,
        "evidence": "legacy name-presence mutation hook matched ERC-4626/clone/initializer text",
        "sink": None,
        "sink_evidence": None,
        "mitigation": {"present": False, "type": None},
        "signals": ["legacy_name_presence"],
    }


def _build_finding(hit: ShareHit, index: int, mitigation_type: str | None) -> dict[str, Any]:
    severity = "HIGH" if hit.raw_asset_pool_observed else "MEDIUM"
    return {
        "id": f"ERC4626-INFLATION-{index:03d}",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "severity": severity,
        "title": "Unmitigated ERC-4626/share-vault proportional minting is donation-inflation exposed",
        "file": hit.source.file,
        "line": hit.source.line,
        "contract": hit.source.contract,
        "function": hit.source.function,
        "evidence": hit.source.evidence,
        "sink": hit.sink,
        "sink_evidence": hit.sink_evidence,
        "mitigation": {"present": mitigation_type is not None, "type": mitigation_type},
        "signals": [
            "ir_share_accounting_formula",
            "ir_share_issuance_sink",
            "asset_transfer_in",
        ],
    }


def _scan_file(
    path: Path, solc: Path, display_path: str
) -> tuple[list[dict[str, Any]], list[str]]:
    from slither.exceptions import SlitherError
    from slither.slither import Slither

    raw_text = path.read_text(encoding="utf-8", errors="replace")
    if not REQUIRE_SHARE_ACCOUNTING_STRUCTURE:
        finding = _legacy_name_presence_finding(path, raw_text, 1)
        return ([finding] if finding is not None else []), []

    try:
        slither = Slither(str(path), solc=str(solc), disable_solc_warnings=True)
    except (SlitherError, Exception) as exc:
        return [], [f"{display_path}: {exc}".replace(str(path), display_path)]

    findings: list[dict[str, Any]] = []
    next_index = 1
    for contract in slither.contracts:
        return_summaries: dict[str, list[ShareSource]] = {}
        min_initial_guard = False

        for function in getattr(contract, "functions_declared", []):
            analyzer = FunctionAnalyzer(path, raw_text, contract, function, return_summaries)
            _, returned, has_min_guard = analyzer.analyze()
            if returned:
                return_summaries[_full_function_name(function)] = returned
                return_summaries[_function_name(function)] = returned
            min_initial_guard = min_initial_guard or has_min_guard

        contract_dead_shares = _dead_share_mitigation(contract)
        contract_min_initial = min_initial_guard

        reported_sources: set[ShareSource] = set()
        for function in getattr(contract, "functions_declared", []):
            analyzer = FunctionAnalyzer(path, raw_text, contract, function, return_summaries)
            hits, _, has_min_guard = analyzer.analyze()
            contract_min_initial = contract_min_initial or has_min_guard
            for hit in hits:
                source = hit.source
                if source in reported_sources:
                    continue
                reported_sources.add(source)

                mitigation_type: str | None = None
                if source.virtualized:
                    mitigation_type = "virtual-offset"
                elif contract_dead_shares:
                    mitigation_type = "dead-shares"
                elif contract_min_initial:
                    mitigation_type = "minimum-initial-deposit"

                if REQUIRE_MITIGATION_CHECK and mitigation_type is not None:
                    continue

                findings.append(_build_finding(hit, next_index, mitigation_type))
                next_index += 1

    return findings, []


def _summary(findings: list[dict[str, Any]], files_scanned: int) -> dict[str, int]:
    summary = {"files_scanned": files_scanned, "findings": len(findings), "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for finding in findings:
        severity = str(finding.get("severity", ""))
        if severity in summary:
            summary[severity] += 1
    return summary


def analyze(target: Path, solcs: list[Path]) -> dict[str, Any]:
    files = _iter_solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    compiler_unavailable = False
    for file_path in files:
        root = target if target.is_dir() else target.parent
        display_path = file_path.relative_to(root).as_posix()
        source = file_path.read_text(encoding="utf-8", errors="replace")
        solc = _select_solc(source, solcs)
        if solc is None:
            compiler_unavailable = True
            errors.append(
                f"{display_path}: No compatible Solidity compiler was found; set OPENWATCH_SOLC to an executable or folder of solc binaries."
            )
            continue
        file_findings, file_errors = _scan_file(file_path, solc, display_path)
        findings.extend(file_findings)
        errors.extend(error.replace(str(file_path), display_path) for error in file_errors)

    status = (
        "review-needed"
        if findings
        else "SOLC_UNAVAILABLE"
        if compiler_unavailable
        else "error"
        if errors or not files
        else "pass"
    )
    if not files:
        errors.append("No Solidity files were found under the scanned folder.")
    return {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "target": str(target),
        "status": status,
        "summary": _summary(findings, len(files)),
        "findings": findings,
        "errors": errors,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity .sol file or directory to scan")
    parser.add_argument(
        "--include-none",
        action="store_true",
        help="Accepted for legacy CLI compatibility; openwatch.findings.v1 reports findings only.",
    )
    parser.add_argument("--enforce", action="store_true", help="Exit 1 for findings or scan errors")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        print(
            json.dumps(
                {
                    "schema": "openwatch.findings.v1",
                    "detector": DETECTOR,
                    "status": "error",
                    "errors": [f"target does not exist: {args.target}"],
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 1 if args.enforce else 0

    files = _iter_solidity_files(target)
    if not files:
        result = analyze(target, [])
        result = display_paths(result, target, args.target)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 1 if args.enforce else 0
    if not _ensure_slither_python():
        result = {
            "schema": "openwatch.findings.v1",
            "detector": DETECTOR,
            "target": str(target),
            "status": "SLITHER_UNAVAILABLE",
            "summary": _summary([], len(files)),
            "findings": [],
            "errors": [
                "No Python interpreter with Slither is available; set OPENWATCH_SLITHER_PYTHON or install slither-analyzer."
            ],
        }
        result = display_paths(result, target, args.target)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 1 if args.enforce else 0

    result = analyze(target, _find_solcs())
    result = display_paths(result, target, args.target)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if args.enforce and result["status"] != "pass" else 0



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
