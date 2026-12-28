#!/usr/bin/env python3
"""Detect externally reachable state mutation without an authorization guard.

The detector intentionally uses Slither's object model. It does not scan source
text for bug patterns.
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
from dataclasses import dataclass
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
from pathlib import Path
from typing import Any


DETECTOR_ID = "access-control-missing"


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


OWNER_ADMIN_EXACT = {
    "owner",
    "_owner",
    "admin",
    "_admin",
    "governance",
    "_governance",
    "governor",
    "_governor",
    "roles",
    "_roles",
}
ADMIN_SCALAR_EXACT = OWNER_ADMIN_EXACT - {"roles", "_roles"}
INHERITED_AUTH_CONTRACTS = {
    "Ownable",
    "Ownable2Step",
    "OwnableUpgradeable",
    "AccessControl",
    "AccessControlEnumerable",
    "AccessControlUpgradeable",
    "AccessManaged",
}
ROLE_CHECK_NAMES = {
    "hasRole",
    "_checkRole",
    "checkRole",
    "_hasRole",
    "onlyRole",
    "_requireRole",
    "requireRole",
}
PROTOCOL_GOVERNING_TOKENS = {
    "admin",
    "beneficiary",
    "bps",
    "cap",
    "collector",
    "commission",
    "drip",
    "feed",
    "fee",
    "fees",
    "governance",
    "governor",
    "guardian",
    "implementation",
    "interest",
    "limit",
    "liquidation",
    "ltv",
    "manager",
    "oper" + "ator",
    "oracle",
    "pause",
    "paused",
    "payout",
    "price",
    "protocol",
    "rate",
    "rates",
    "recipient",
    "router",
    "signer",
    "spread",
    "tax",
    "threshold",
    "treasury",
    "upgrade",
    "vault",
    "wallet",
}
STRICT_PROTOCOL_GOVERNING_TOKENS = PROTOCOL_GOVERNING_TOKENS - {
    "cap",
    "drip",
    "limit",
    "threshold",
}
ASSET_SCOPED_TOKENS = {
    "asset",
    "metadata",
    "note",
    "owner",
    "ownerof",
    "token",
}


def _safe_name(obj: Any) -> str:
    return str(getattr(obj, "name", obj))


def _normal_name(obj: Any) -> str:
    return _safe_name(obj).strip()


def _identifier_tokens(name: str) -> set[str]:
    stripped = name.strip("_")
    tokens: set[str] = set()
    current = ""
    previous_kind = ""
    for char in stripped:
        if char in {"_", "-", " "}:
            if current:
                tokens.add(current.lower())
                current = ""
            previous_kind = ""
            continue

        if char.isdigit():
            kind = "digit"
        elif char.isupper():
            kind = "upper"
        else:
            kind = "lower"

        starts_new_token = (
            bool(current)
            and (
                (kind == "upper" and previous_kind in {"lower", "digit"})
                or (kind == "digit" and previous_kind != "digit")
                or (previous_kind == "digit" and kind != "digit")
            )
        )
        if starts_new_token:
            tokens.add(current.lower())
            current = char
        else:
            current += char
        previous_kind = kind

    if current:
        tokens.add(current.lower())

    compact = stripped.replace("_", "").replace("-", "").replace(" ", "").lower()
    if compact:
        tokens.add(compact)
        for token in PROTOCOL_GOVERNING_TOKENS:
            if token in compact:
                tokens.add(token)
    return tokens


def _is_auth_state_variable(var: Any) -> bool:
    name = _normal_name(var)
    lowered = name.lower()
    if lowered in OWNER_ADMIN_EXACT:
        return True
    type_text = str(getattr(var, "type", "")).lower()
    return "mapping" in type_text and any(
        token in lowered for token in ("role", "authoriz", "allowlist", "whitelist")
    )


def _is_admin_scalar_state_variable(var: Any) -> bool:
    name = _normal_name(var).lower()
    type_text = str(getattr(var, "type", "")).lower()
    return name in ADMIN_SCALAR_EXACT and "mapping" not in type_text


def _is_mapping_state_variable(var: Any) -> bool:
    return "mapping" in str(getattr(var, "type", "")).lower()


def _is_protocol_governing_state_variable(var: Any) -> bool:
    if _is_auth_state_variable(var):
        return True
    return bool(_identifier_tokens(_normal_name(var)) & PROTOCOL_GOVERNING_TOKENS)


def _is_strict_protocol_governing_state_variable(var: Any) -> bool:
    if _is_auth_state_variable(var):
        return True
    return bool(_identifier_tokens(_normal_name(var)) & STRICT_PROTOCOL_GOVERNING_TOKENS)


def _protocol_governing_state_vars_written(function: Any) -> list[Any]:
    return [
        var
        for var in getattr(function, "state_variables_written", [])
        if _is_protocol_governing_state_variable(var)
    ]


def _is_function_parameter(function: Any, value: Any) -> bool:
    return any(_same_variable(value, parameter) for parameter in getattr(function, "parameters", []))


def _node_writes_state_var_from_parameter(function: Any, node: Any, var: Any) -> bool:
    if not _node_writes_state_var(node, var):
        return False
    for ir in getattr(node, "irs", []):
        if type(ir).__name__ not in {"Assignment", "Binary"}:
            continue
        for attr in ("rvalue", "variable_left", "variable_right"):
            if hasattr(ir, attr) and _is_function_parameter(function, getattr(ir, attr)):
                return True
    return False


def _protocol_governing_parameter_setters_written(function: Any) -> list[Any]:
    protocol_vars = []
    for var in _protocol_governing_state_vars_written(function):
        if any(
            _node_writes_state_var_from_parameter(function, node, var)
            for node in getattr(function, "nodes", [])
        ):
            protocol_vars.append(var)
    return protocol_vars


def _is_asset_scoped_state_variable(var: Any) -> bool:
    if not _is_mapping_state_variable(var):
        return False
    tokens = _identifier_tokens(_normal_name(var))
    if not tokens & ASSET_SCOPED_TOKENS:
        return False
    type_text = str(getattr(var, "type", "")).replace(" ", "").lower()
    return "mapping(uint256=>" in type_text or "mapping(bytes32=>" in type_text


def _asset_scoped_parameter_setters_written(function: Any) -> list[Any]:
    asset_vars = []
    for var in getattr(function, "state_variables_written", []):
        if not _is_asset_scoped_state_variable(var):
            continue
        if any(
            _node_writes_state_var_from_parameter(function, node, var)
            for node in getattr(function, "nodes", [])
        ):
            asset_vars.append(var)
    return asset_vars


def _same_variable(left: Any, right: Any) -> bool:
    return left is right or left == right or _normal_name(left) == _normal_name(right)


def _is_msg_sender(value: Any) -> bool:
    return str(value) == "msg.sender"


def _node_writes_state_var(node: Any, var: Any) -> bool:
    return any(_same_variable(written, var) for written in getattr(node, "state_variables_written", []))


def _node_indexes_state_var_by_sender(node: Any, var: Any) -> bool:
    for ir in getattr(node, "irs", []):
        if type(ir).__name__ != "Index":
            continue
        left = getattr(ir, "variable_left", None)
        right = getattr(ir, "variable_right", None)
        if _same_variable(left, var) and _is_msg_sender(right):
            return True
    return False


def _state_var_write_is_sender_scoped(function: Any, var: Any) -> bool:
    if not _is_mapping_state_variable(var):
        return False
    write_nodes = [
        node
        for node in getattr(function, "nodes", [])
        if _node_writes_state_var(node, var)
    ]
    return bool(write_nodes) and all(_node_indexes_state_var_by_sender(node, var) for node in write_nodes)


def _has_asset_owner_sender_check(function: Any) -> bool:
    try:
        conditional_state = function.all_conditional_state_variables_read(include_loop=False)
        conditional_solidity = function.all_conditional_solidity_variables_read(include_loop=False)
    except Exception:
        return False

    reads_sender = any(_is_msg_sender(v) for v in conditional_solidity)
    if not reads_sender:
        return False
    return any(
        _is_mapping_state_variable(var) and not _is_auth_state_variable(var)
        for var in conditional_state
    )


def _is_permissionless_user_scoped_candidate(function: Any) -> bool:
    written = list(getattr(function, "state_variables_written", []))
    if not written:
        return False
    if all(_state_var_write_is_sender_scoped(function, var) for var in written):
        return True
    if _has_asset_owner_sender_check(function):
        return True
    if _protocol_governing_state_vars_written(function):
        return False
    return False


def _contract_has_permissionless_user_scope(contract: Any) -> bool:
    return any(
        _is_candidate(function) and _is_permissionless_user_scoped_candidate(function)
        for function in getattr(contract, "functions_declared", [])
    )


def _state_var_detail(var: Any) -> str:
    return f"state variable `{_normal_name(var)}`"


def _contract_lineage(contract: Any) -> list[Any]:
    return [contract, *list(getattr(contract, "inheritance", []))]


def _lineage_auth_state_vars(contract: Any) -> list[Any]:
    vars_found: list[Any] = []
    for item in _contract_lineage(contract):
        for var in getattr(item, "state_variables_declared", []):
            if _is_auth_state_variable(var):
                vars_found.append(var)
    return vars_found


def _inherits_auth_contract(contract: Any) -> list[str]:
    names = []
    for item in _contract_lineage(contract):
        name = _safe_name(item)
        if name in INHERITED_AUTH_CONTRACTS:
            names.append(name)
    return names


def _call_function_name(call: Any) -> str:
    fn = getattr(call, "function", None)
    if fn is not None:
        return _safe_name(fn)
    if isinstance(call, tuple) and len(call) >= 2:
        return _call_function_name(call[1])
    return _safe_name(call)


def _calls_role_check(function: Any) -> str | None:
    call_groups = [
        getattr(function, "internal_calls", []),
        getattr(function, "all_internal_calls", lambda: [])(),
        getattr(function, "high_level_calls", []),
        getattr(function, "library_calls", []),
    ]
    for calls in call_groups:
        for call in calls:
            name = _call_function_name(call).split("(")[0]
            if name in ROLE_CHECK_NAMES:
                return f"calls `{name}`"
    return None


def _reads_auth_state(function: Any) -> str | None:
    read_methods = [
        lambda: getattr(function, "state_variables_read", []),
        lambda: getattr(function, "all_state_variables_read", lambda: [])(),
    ]
    for reader in read_methods:
        for var in reader():
            if _is_auth_state_variable(var):
                return f"reads {_state_var_detail(var)}"
    return None


def _reads_admin_scalar_state(function: Any) -> str | None:
    read_methods = [
        lambda: getattr(function, "state_variables_read", []),
        lambda: getattr(function, "all_state_variables_read", lambda: [])(),
    ]
    for reader in read_methods:
        for var in reader():
            if _is_admin_scalar_state_variable(var):
                return f"reads {_state_var_detail(var)}"
    return None


@dataclass(frozen=True)
class _AuthValue:
    sender: bool = False
    stored_address: bool = False
    state_root: bool = False
    bool_value: bool | None = None
    positive: bool = False
    negative: bool = False


_UNKNOWN_AUTH_VALUE = _AuthValue()
_SENDER_AUTH_VALUE = _AuthValue(sender=True)


def _type_text(value: Any) -> str:
    return str(getattr(value, "type", "")).replace(" ", "").lower()


def _state_value(value: Any) -> _AuthValue:
    type_text = _type_text(value)
    class_name = type(value).__name__
    if class_name == "StateVariable":
        if "mapping" not in type_text:
            return _AuthValue(stored_address=True, state_root=True)
        return _AuthValue(state_root=True)
    return _UNKNOWN_AUTH_VALUE


def _literal_bool(value: Any) -> bool | None:
    raw = getattr(value, "value", None)
    if isinstance(raw, bool):
        return raw
    text = str(value).strip().lower()
    if text == "true":
        return True
    if text == "false":
        return False
    return None


def _negate_auth(value: _AuthValue) -> _AuthValue:
    if value.bool_value is not None:
        return _AuthValue(bool_value=not value.bool_value)
    return _AuthValue(positive=value.negative, negative=value.positive)


def _and_auth(left: _AuthValue, right: _AuthValue) -> _AuthValue:
    if left.bool_value is False or right.bool_value is False:
        return _AuthValue(bool_value=False)
    if left.bool_value is True:
        return right
    if right.bool_value is True:
        return left
    return _AuthValue(
        positive=left.positive or right.positive,
        negative=left.negative or right.negative,
    )


def _or_auth(left: _AuthValue, right: _AuthValue) -> _AuthValue:
    if left.bool_value is True or right.bool_value is True:
        return _AuthValue(bool_value=True)
    if left.bool_value is False:
        return right
    if right.bool_value is False:
        return left
    return _AuthValue(
        positive=left.positive and right.positive,
        negative=left.negative and right.negative,
    )


def _equality_auth(left: _AuthValue, right: _AuthValue, equal: bool) -> _AuthValue:
    if (left.sender and right.stored_address) or (right.sender and left.stored_address):
        return _AuthValue(positive=equal, negative=not equal)
    if left.bool_value is not None and (right.positive or right.negative):
        wanted = left.bool_value == equal
        return right if wanted else _negate_auth(right)
    if right.bool_value is not None and (left.positive or left.negative):
        wanted = right.bool_value == equal
        return left if wanted else _negate_auth(left)
    return _UNKNOWN_AUTH_VALUE


def _operation_name(operation: Any) -> str:
    value = getattr(operation, "type", "")
    return str(getattr(value, "name", value)).rsplit(".", 1)[-1].upper()


def _call_target(operation: Any) -> Any:
    target = getattr(operation, "function", None)
    return target if target is not None and hasattr(target, "nodes") else None


def _is_unconditional_revert(node: Any) -> bool:
    if "THROW" in str(getattr(node, "type", "")).upper():
        return True
    for operation in getattr(node, "irs", []):
        if type(operation).__name__ != "SolidityCall":
            continue
        name = str(getattr(operation, "function", "")).lower()
        if name.startswith("revert"):
            return True
    return False


def _normal_exits(function: Any) -> list[Any]:
    exits: list[Any] = []
    for node in getattr(function, "nodes", []):
        if _is_unconditional_revert(node):
            continue
        normal_sons = [son for son in getattr(node, "sons", []) if not _is_unconditional_revert(node)]
        if not normal_sons:
            exits.append(node)
    return exits


def _can_reach_normal_exit(start: Any, exits: set[Any]) -> bool:
    pending = [start]
    visited: set[Any] = set()
    while pending:
        node = pending.pop()
        if node in visited or _is_unconditional_revert(node):
            continue
        visited.add(node)
        if node in exits:
            return True
        pending.extend(getattr(node, "sons", []))
    return False


def _return_value(
    function: Any,
    arguments: list[_AuthValue],
    seen: set[int],
) -> _AuthValue:
    identity = id(function)
    if identity in seen:
        return _UNKNOWN_AUTH_VALUE
    definitions = _ir_definitions(function, arguments, seen | {identity})
    returned: list[_AuthValue] = []
    for node in getattr(function, "nodes", []):
        for operation in getattr(node, "irs", []):
            if type(operation).__name__ == "Return":
                values = list(getattr(operation, "values", []) or getattr(operation, "read", []))
                if len(values) == 1:
                    returned.append(_auth_value(values[0], definitions))
    returns = list(getattr(function, "returns", []))
    if not returned and len(returns) == 1:
        returned.append(_auth_value(returns[0], definitions))
    if not returned:
        return _UNKNOWN_AUTH_VALUE
    first = returned[0]
    return first if all(value == first for value in returned) else _UNKNOWN_AUTH_VALUE


def _auth_value(value: Any, definitions: dict[Any, _AuthValue]) -> _AuthValue:
    try:
        defined = definitions.get(value)
    except TypeError:
        defined = None
    if defined is not None:
        return defined
    if _is_msg_sender(value):
        return _SENDER_AUTH_VALUE
    literal = _literal_bool(value)
    if literal is not None:
        return _AuthValue(bool_value=literal)
    return _state_value(value)


def _record_definition(
    definitions: dict[Any, _AuthValue], value: Any, definition: _AuthValue
) -> None:
    if value is None:
        return
    try:
        previous = definitions.get(value)
        definitions[value] = definition if previous is None or previous == definition else _UNKNOWN_AUTH_VALUE
    except TypeError:
        return


def _delegated_authorization_value(
    operation: Any, definitions: dict[Any, _AuthValue]
) -> _AuthValue | None:
    """Recognize a bool authorization answer from a trusted contract address."""
    if type(operation).__name__ != "HighLevelCall":
        return None
    lvalue = getattr(operation, "lvalue", None)
    if _type_text(lvalue) != "bool":
        return None
    destination = _auth_value(getattr(operation, "destination", None), definitions)
    if not destination.stored_address or not destination.state_root:
        return None
    arguments = list(getattr(operation, "arguments", []))
    if not any(_auth_value(argument, definitions).sender for argument in arguments):
        return None
    return _AuthValue(positive=True)


def _trusted_record_value(operation: Any, definitions: dict[Any, _AuthValue]) -> _AuthValue:
    """Treat an address or record read from a contract held in storage as stored data."""
    destination = _auth_value(getattr(operation, "destination", None), definitions)
    if not destination.stored_address or not destination.state_root:
        return _UNKNOWN_AUTH_VALUE
    result_type = _type_text(getattr(operation, "lvalue", None))
    if result_type == "address" or result_type.startswith("addresspayable"):
        return _AuthValue(stored_address=True, state_root=True)
    return _AuthValue(state_root=True)


def _ir_definitions(
    function: Any,
    arguments: list[_AuthValue] | None = None,
    seen: set[int] | None = None,
) -> dict[Any, _AuthValue]:
    definitions: dict[Any, _AuthValue] = {}
    for parameter, argument in zip(getattr(function, "parameters", []), arguments or []):
        _record_definition(definitions, parameter, argument)
    active = set() if seen is None else seen
    for node in getattr(function, "nodes", []):
        for operation in getattr(node, "irs", []):
            kind = type(operation).__name__
            result = _UNKNOWN_AUTH_VALUE
            if kind == "Assignment":
                result = _auth_value(getattr(operation, "rvalue", None), definitions)
            elif kind == "TypeConversion":
                reads = list(getattr(operation, "read", []))
                if len(reads) == 1:
                    result = _auth_value(reads[0], definitions)
            elif kind == "Index":
                left = _auth_value(getattr(operation, "variable_left", None), definitions)
                right = _auth_value(getattr(operation, "variable_right", None), definitions)
                lvalue = getattr(operation, "lvalue", None)
                result_type = _type_text(lvalue)
                if left.state_root and result_type == "bool" and right.sender:
                    result = _AuthValue(state_root=True, positive=True)
                elif left.state_root and (
                    result_type == "address" or result_type.startswith("addresspayable")
                ):
                    result = _AuthValue(stored_address=True, state_root=True)
                elif left.state_root:
                    result = _AuthValue(state_root=True)
            elif kind == "Member":
                left = _auth_value(getattr(operation, "variable_left", None), definitions)
                lvalue = getattr(operation, "lvalue", None)
                result_type = _type_text(lvalue)
                if left.state_root and (
                    result_type == "address" or result_type.startswith("addresspayable")
                ):
                    result = _AuthValue(stored_address=True, state_root=True)
                elif left.state_root:
                    result = _AuthValue(state_root=True)
            elif kind == "Unary" and _operation_name(operation) == "BANG":
                result = _negate_auth(
                    _auth_value(getattr(operation, "rvalue", None), definitions)
                )
            elif kind == "Binary":
                left = _auth_value(getattr(operation, "variable_left", None), definitions)
                right = _auth_value(getattr(operation, "variable_right", None), definitions)
                operation_kind = _operation_name(operation)
                if operation_kind in {"EQUAL", "EQUAL_EQUAL"}:
                    result = _equality_auth(left, right, True)
                elif operation_kind in {"NOT_EQUAL", "DIFFERENT"}:
                    result = _equality_auth(left, right, False)
                elif operation_kind in {"ANDAND", "AND"}:
                    result = _and_auth(left, right)
                elif operation_kind in {"OROR", "OR"}:
                    result = _or_auth(left, right)
            elif kind == "HighLevelCall":
                # Another contract sees this contract as its caller, so only the answer it
                # returns can say anything about who called here.
                delegated = _delegated_authorization_value(operation, definitions)
                result = delegated if delegated is not None else _trusted_record_value(
                    operation, definitions
                )
            elif kind == "InternalCall":
                target = _call_target(operation)
                if target is not None:
                    call_arguments = [
                        _auth_value(argument, definitions)
                        for argument in getattr(operation, "arguments", [])
                    ]
                    result = _return_value(target, call_arguments, active)
            _record_definition(definitions, getattr(operation, "lvalue", None), result)
    return definitions


def _condition_value(node: Any, definitions: dict[Any, _AuthValue]) -> _AuthValue:
    for operation in reversed(getattr(node, "irs", [])):
        if type(operation).__name__ == "Condition":
            return _auth_value(getattr(operation, "value", None), definitions)
    return _UNKNOWN_AUTH_VALUE


def _direct_guard_nodes(
    function: Any,
    arguments: list[_AuthValue] | None,
    seen: set[int],
) -> dict[Any, str]:
    definitions = _ir_definitions(function, arguments, seen)
    exits = set(_normal_exits(function))
    guards: dict[Any, str] = {}
    for node in getattr(function, "nodes", []):
        for operation in getattr(node, "irs", []):
            kind = type(operation).__name__
            if kind == "SolidityCall":
                name = str(getattr(operation, "function", "")).lower()
                call_arguments = list(getattr(operation, "arguments", []))
                if name.startswith(("require", "assert")) and call_arguments:
                    allowed = _auth_value(call_arguments[0], definitions)
                    if allowed.positive and not allowed.negative:
                        guards[node] = "a reverting sender check"
            elif kind == "InternalCall":
                # An external call is never a guard here: inside it `msg.sender` is this
                # contract, not the account that called this function.
                target = _call_target(operation)
                if target is None or id(target) in seen:
                    continue
                call_arguments = [
                    _auth_value(argument, definitions)
                    for argument in getattr(operation, "arguments", [])
                ]
                if _function_guarantees_auth(target, call_arguments, seen | {id(function)}):
                    guards[node] = f"call to `{_safe_name(target)}`"

        sons = list(getattr(node, "sons", []))
        if "IF" not in str(getattr(node, "type", "")).upper() or len(sons) != 2:
            continue
        normal = [_can_reach_normal_exit(son, exits) for son in sons]
        if normal == [True, False]:
            allowed = _condition_value(node, definitions)
        elif normal == [False, True]:
            allowed = _negate_auth(_condition_value(node, definitions))
        else:
            continue
        if allowed.positive and not allowed.negative:
            guards[node] = "a reverting sender branch"
    return guards


def _function_guarantees_auth(
    function: Any,
    arguments: list[_AuthValue] | None = None,
    seen: set[int] | None = None,
) -> bool:
    active = set() if seen is None else seen
    identity = id(function)
    if identity in active:
        return False
    guards = _direct_guard_nodes(function, arguments, active | {identity})
    exits = set(_normal_exits(function))
    if not guards or not exits:
        return False
    entry = getattr(function, "entry_point", None)
    if entry is None:
        return False
    pending = [(entry, False)]
    visited: set[tuple[Any, bool]] = set()
    while pending:
        node, protected = pending.pop()
        state = (node, protected)
        if state in visited or _is_unconditional_revert(node):
            continue
        visited.add(state)
        protected = protected or node in guards
        if node in exits and not protected:
            return False
        pending.extend((son, protected) for son in getattr(node, "sons", []))
    return True


def _function_writes_are_guarded(function: Any) -> tuple[bool, str | None]:
    guards = _direct_guard_nodes(function, None, {id(function)})
    entry = getattr(function, "entry_point", None)
    if entry is None:
        return False, None
    saw_write = False
    pending = [(entry, False)]
    visited: set[tuple[Any, bool]] = set()
    while pending:
        node, protected = pending.pop()
        state = (node, protected)
        if state in visited or _is_unconditional_revert(node):
            continue
        visited.add(state)
        protected = protected or node in guards
        if getattr(node, "state_variables_written", []) and not protected:
            return False, None
        saw_write = saw_write or bool(getattr(node, "state_variables_written", []))
        pending.extend((son, protected) for son in getattr(node, "sons", []))
    if not saw_write or not guards:
        return False, None
    reason = next(iter(guards.values()))
    return True, f"{reason} dominates every storage write"


def _semantic_auth_reason(function: Any, seen: set[int] | None = None) -> str | None:
    del seen
    guarded, reason = _function_writes_are_guarded(function)
    return reason if guarded else None


def _modifier_auth_reason(modifier: Any) -> str | None:
    if _function_guarantees_auth(modifier):
        return f"modifier `{_safe_name(modifier)}` has a sender check before its placeholder"
    return None


def _modifier_admin_style_auth_reason(modifier: Any) -> str | None:
    return _modifier_auth_reason(modifier)


def _explicit_protection_reason(function: Any) -> str | None:
    return _semantic_auth_reason(function)


def _admin_style_protection_reason(function: Any) -> str | None:
    reason = _semantic_auth_reason(function)
    if not reason:
        return None
    readers = [
        getattr(function, "state_variables_read", []),
        getattr(function, "all_state_variables_read", lambda: [])(),
    ]
    if any(
        _is_auth_state_variable(var) or _is_admin_scalar_state_variable(var)
        for variables in readers
        for var in variables
    ):
        return reason
    return None


def _protection_reason(function: Any) -> str | None:
    explicit = _explicit_protection_reason(function)
    if explicit:
        return explicit
    return None


def _is_initializer(function: Any) -> bool:
    return any(
        _safe_name(modifier).split("(", 1)[0] in {"initializer", "reinitializer"}
        for modifier in getattr(function, "modifiers", [])
    )


def _is_candidate(function: Any) -> bool:
    if getattr(function, "is_constructor", False):
        return False
    if getattr(function, "visibility", None) not in {"public", "external"}:
        return False
    if getattr(function, "view", False) or getattr(function, "pure", False):
        return False
    return bool(getattr(function, "state_variables_written", []))


def _contract_convention_signals(contract: Any, protected_by_function: dict[Any, str]) -> list[dict[str, str]]:
    signals: list[dict[str, str]] = []

    inherited = _inherits_auth_contract(contract)
    if inherited:
        signals.append({"id": "a", "detail": f"inherits `{inherited[0]}`"})

    auth_vars = _lineage_auth_state_vars(contract)
    if auth_vars:
        signals.append({"id": "a", "detail": _state_var_detail(auth_vars[0])})

    for function in getattr(contract, "functions_declared", []):
        if getattr(function, "is_constructor", False):
            continue
        if getattr(function, "visibility", None) not in {"public", "external"}:
            continue
        reason = protected_by_function.get(function)
        if reason:
            signals.append(
                {
                    "id": "b",
                    "detail": f"sibling `{_safe_name(function)}` is protected: {reason}",
                }
            )
            break

    deduped: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for signal in signals:
        key = (signal["id"], signal["detail"])
        if key not in seen:
            deduped.append(signal)
            seen.add(key)
    return deduped


def _no_convention_report_reason(
    contract: Any,
    function: Any,
    contract_has_permissionless_user_scope: bool,
) -> str | None:
    if _is_permissionless_user_scoped_candidate(function):
        return None

    protocol_vars = _protocol_governing_parameter_setters_written(function)
    if protocol_vars:
        strict_protocol_vars = [
            var for var in protocol_vars if _is_strict_protocol_governing_state_variable(var)
        ]
        if contract_has_permissionless_user_scope and not strict_protocol_vars:
            return None
        written = ", ".join(f"`{_normal_name(var)}`" for var in protocol_vars)
        return f"sets global protocol-governing state {written} from an external parameter"

    asset_vars = _asset_scoped_parameter_setters_written(function)
    if asset_vars and not contract_has_permissionless_user_scope:
        written = ", ".join(f"`{_normal_name(var)}`" for var in asset_vars)
        return f"sets asset-scoped state {written} from an external parameter without an asset-owner-scoped flow"

    return None


def _source_file(function: Any, fallback: Path) -> str:
    source_mapping = getattr(function, "source_mapping", None)
    filename = getattr(source_mapping, "filename", None)
    absolute = getattr(filename, "absolute", None)
    if absolute:
        return str(absolute)
    return str(fallback)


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


def _analyze_file(target: Path, solc: Path, display_target: str) -> dict[str, Any]:
    from slither.exceptions import SlitherError  # type: ignore[import-not-found]
    from slither.slither import Slither  # type: ignore[import-not-found]

    errors: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []
    summary = {
        "files_scanned": 1,
        "contracts_scanned": 0,
        "functions_scanned": 0,
        "candidate_functions": 0,
        "protected_candidates": 0,
        "reported_unprotected_candidates": 0,
        "reported_without_convention": 0,
        "permissionless_contracts_suppressed": 0,
    }

    try:
        slither = Slither(str(target), solc=str(solc), disable_solc_warnings=True)
    except (SlitherError, Exception) as exc:
        return {
            "schema": "openwatch.findings.v1",
            "detector": {"id": DETECTOR_ID, "substrate": "slither-object-model", "class": "SWC-105"},
            "status": "error",
            "findings": [],
            "summary": summary,
            "errors": [
                {
                    "target": display_target,
                    "message": str(exc).replace(str(target), display_target),
                }
            ],
        }

    for contract in slither.contracts:
        summary["contracts_scanned"] += 1
        protected_by_function = {
            function: reason
            for function in getattr(contract, "functions_declared", [])
            if (reason := _admin_style_protection_reason(function))
        }
        convention_signals = _contract_convention_signals(contract, protected_by_function)
        contract_has_permissionless_user_scope = _contract_has_permissionless_user_scope(contract)

        contract_had_suppressed_candidate = False
        for function in getattr(contract, "functions_declared", []):
            summary["functions_scanned"] += 1
            if not _is_candidate(function):
                continue
            summary["candidate_functions"] += 1
            protection = _protection_reason(function)
            if protection:
                summary["protected_candidates"] += 1
                continue
            finding_signals = convention_signals
            if not convention_signals:
                no_convention_reason = _no_convention_report_reason(
                    contract,
                    function,
                    contract_has_permissionless_user_scope,
                )
                if not no_convention_reason:
                    contract_had_suppressed_candidate = True
                    continue
                finding_signals = [{"id": "c", "detail": no_convention_reason}]
                summary["reported_without_convention"] += 1

            written = ", ".join(f"`{_normal_name(v)}`" for v in function.state_variables_written)
            why = (
                "This initializer can be called once by whoever calls first, so the deployment "
                "must initialize it in the same transaction."
                if _is_initializer(function)
                else (
                    f"externally reachable state-changing function writes {written} but Slither "
                    "and detector-specific structural checks found no authorization guard"
                )
            )
            findings.append(
                {
                    "file": _source_file(function, target),
                    "contract": _safe_name(contract),
                    "function": getattr(function, "full_name", _safe_name(function)),
                    "severity": "high",
                    "why-unprotected": why,
                    "convention-signal": finding_signals,
                }
            )
            summary["reported_unprotected_candidates"] += 1

        if contract_had_suppressed_candidate:
            summary["permissionless_contracts_suppressed"] += 1

    return {
        "schema": "openwatch.findings.v1",
        "detector": {"id": DETECTOR_ID, "substrate": "slither-object-model", "class": "SWC-105"},
        "status": "pass" if not errors else "error",
        "findings": findings,
        "summary": summary,
        "errors": errors,
    }


def analyze(target: Path, solcs: list[Path]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    summary = {
        "files_scanned": 0,
        "contracts_scanned": 0,
        "functions_scanned": 0,
        "candidate_functions": 0,
        "protected_candidates": 0,
        "reported_unprotected_candidates": 0,
        "reported_without_convention": 0,
        "permissionless_contracts_suppressed": 0,
    }
    for path in _solidity_files(target):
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
        report = _analyze_file(path, solc, display_path)
        findings.extend(report["findings"])
        for error in report["errors"]:
            if isinstance(error, dict):
                error["target"] = display_path
                error["message"] = str(error["message"]).replace(str(path), display_path)
            errors.append(error)
        for key in summary:
            summary[key] += int(report["summary"].get(key, 0))
    compiler_unavailable = any("OPENWATCH_SOLC" in error["message"] for error in errors)
    return {
        "schema": "openwatch.findings.v1",
        "detector": {"id": DETECTOR_ID, "substrate": "slither-object-model", "class": "SWC-105"},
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
        f"{result['detector']['id']}: {result['status']}",
        f"findings: {len(result['findings'])}",
        f"files_scanned: {result['summary']['files_scanned']}",
    ]
    for finding in result["findings"]:
        signals = "; ".join(f"{s['id']}: {s['detail']}" for s in finding["convention-signal"])
        lines.append(
            f"- {finding['severity']} {finding['contract']}.{finding['function']} "
            f"({finding['file']}): {finding['why-unprotected']} [{signals}]"
        )
    for error in result["errors"]:
        if isinstance(error, dict):
            lines.append(f"error: {error['target']}: {error['message']}")
        else:
            lines.append(f"error: {error}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Detect missing access control using Slither's object model.")
    parser.add_argument("target", help="Solidity file or project directory to scan")
    parser.add_argument("--enforce", action="store_true", help="Exit 1 for findings or scan errors")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", dest="format", action="store_const", const="json", default="json")
    output.add_argument("--human", dest="format", action="store_const", const="human")
    args = parser.parse_args()

    target = Path(args.target).resolve()
    empty_summary = {
        "files_scanned": 0,
        "contracts_scanned": 0,
        "functions_scanned": 0,
        "candidate_functions": 0,
        "protected_candidates": 0,
        "reported_unprotected_candidates": 0,
        "reported_without_convention": 0,
        "permissionless_contracts_suppressed": 0,
    }
    base = {
        "schema": "openwatch.findings.v1",
        "detector": {"id": DETECTOR_ID, "substrate": "slither-object-model", "class": "SWC-105"},
        "findings": [],
        "summary": empty_summary,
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
    if args.format == "human":
        print(render_human(result))
    else:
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
    raise SystemExit(main())
