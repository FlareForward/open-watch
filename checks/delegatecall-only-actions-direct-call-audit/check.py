#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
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


RULE_DIRECT = "DOA-001"
RULE_DIRECT_NAME = "DELEGATECALL_ONLY_DIRECT_CALL_REACHABLE"
RULE_GUARD = "DOA-002"
RULE_GUARD_NAME = "GUARD_PRESENT_SUPPRESSED"
RULE_PARSE = "DOA-003"
RULE_PARSE_NAME = "UNPARSEABLE_SOURCE"
RULE_NO_FILES = "NO_SOLIDITY_FILES_FOUND"

CRITICAL_METHOD_RE = re.compile(r"quit|exit|transferOwnership|move|allow|approve|give|enter", re.I)
MSG_SENDER_RE = re.compile(r"\bmsg\s*\.\s*sender\b")
GUARD_NAME_RE = re.compile(r"\b(?:onlyProxy|onlyDelegateCall|_checkNotDelegated|notDelegated)\b")
ADDRESS_THIS_RE = re.compile(r"address\s*\(\s*this\s*\)")
SELF_ASSIGN_RE = re.compile(
    r"\b(?:address\s+)?(?:private\s+|public\s+|internal\s+|constant\s+|immutable\s+)*"
    r"(?:immutable|constant)\b[^;=]*\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*address\s*\(\s*this\s*\)",
    re.S,
)
DECL_RE = re.compile(r"\b(?:(abstract)\s+)?(contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
FUNC_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
MOD_RE = re.compile(r"\bmodifier\s+([A-Za-z_][A-Za-z0-9_]*)\b")
EXTERNAL_TYPED_CALL_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*([A-Za-z_][A-Za-z0-9_\.]*(?:\s*\[[^\]]+\])?)\s*\)\s*"
    r"\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
BUILTIN_GUARD_BASE_RE = re.compile(r"(?:^|\.)(UUPSUpgradeable|UUPSUpgradeableUpgradeable)$")

# The mutation self-test flips this sentinel on a copied detector to prove guard tests fail red.
GUARD_DETECTION_ENABLED = True


@dataclass
class ModifierDef:
    name: str
    header: str
    body: str
    line: int


@dataclass
class FunctionDef:
    name: str
    header: str
    params: str
    body: str
    modifiers: list[str]
    line: int
    visibility: str | None
    state_changing: bool
    body_start: int


@dataclass
class ContractDef:
    path: Path
    kind: str
    name: str
    bases: list[str]
    raw_segment: str
    clean_segment: str
    raw_body: str
    clean_body: str
    line: int
    functions: list[FunctionDef] = field(default_factory=list)
    modifiers: dict[str, ModifierDef] = field(default_factory=dict)


@dataclass
class ExternalCall:
    interface: str
    target: str
    method: str
    args_text: str
    args: list[str]
    line: int


def strip_comments_and_strings(source: str) -> str:
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out.extend("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.extend("  ")
            i += 2
            while i < n - 1:
                if source[i] == "*" and source[i + 1] == "/":
                    out.extend("  ")
                    i += 2
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue
        if ch in {"'", '"'}:
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                cur = source[i]
                if cur == "\\":
                    out.append(" ")
                    if i + 1 < n:
                        out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                    continue
                out.append("\n" if cur == "\n" else " ")
                i += 1
                if cur == quote:
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def line_for_pos(text: str, pos: int) -> int:
    return text.count("\n", 0, max(0, pos)) + 1


def find_matching(text: str, open_index: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def find_body_or_semicolon(text: str, start: int) -> tuple[str, int]:
    paren_depth = 0
    bracket_depth = 0
    for i in range(start, len(text)):
        ch = text[i]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif paren_depth == 0 and bracket_depth == 0:
            if ch == "{":
                return "body", i
            if ch == ";":
                return "semicolon", i
    return "missing", -1


def split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    for i, ch in enumerate(text):
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth = max(0, brace_depth - 1)
        elif ch == "," and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def remove_balanced_keyword_groups(text: str, keywords: Iterable[str]) -> str:
    cleaned = text
    for keyword in keywords:
        pattern = re.compile(r"\b" + re.escape(keyword) + r"\s*\(")
        while True:
            match = pattern.search(cleaned)
            if not match:
                break
            open_index = cleaned.find("(", match.start())
            close_index = find_matching(cleaned, open_index, "(", ")")
            if close_index == -1:
                break
            cleaned = cleaned[: match.start()] + " " * (close_index + 1 - match.start()) + cleaned[close_index + 1 :]
    return cleaned


def parse_bases(header: str) -> list[str]:
    match = re.search(r"\bis\b(.*)$", header, re.S)
    if not match:
        return []
    bases: list[str] = []
    for base_expr in split_top_level_commas(match.group(1)):
        base_expr = re.sub(r"\(.*\)$", "", base_expr.strip(), flags=re.S).strip()
        found = IDENT_RE.findall(base_expr)
        if found:
            bases.append(found[-1])
    return bases


def parse_modifier_names(header_after_params: str) -> list[str]:
    scrubbed = remove_balanced_keyword_groups(header_after_params, ["returns", "override"])
    skip = {
        "external",
        "public",
        "internal",
        "private",
        "view",
        "pure",
        "payable",
        "virtual",
        "returns",
        "override",
        "memory",
        "calldata",
        "storage",
    }
    names: list[str] = []
    for token in IDENT_RE.findall(scrubbed):
        if token not in skip and token not in names:
            names.append(token)
    return names


def parse_modifiers(clean_body: str, source: str, absolute_body_start: int) -> tuple[dict[str, ModifierDef], list[dict[str, Any]]]:
    modifiers: dict[str, ModifierDef] = {}
    errors: list[dict[str, Any]] = []
    pos = 0
    while True:
        match = MOD_RE.search(clean_body, pos)
        if not match:
            break
        state, boundary = find_body_or_semicolon(clean_body, match.end())
        line = line_for_pos(source, absolute_body_start + match.start())
        if state == "missing":
            errors.append(parse_error(source, absolute_body_start + match.start(), "Could not find modifier body or semicolon."))
            pos = match.end()
            continue
        header = clean_body[match.start() : boundary]
        if state == "semicolon":
            modifiers[match.group(1)] = ModifierDef(match.group(1), header, "", line)
            pos = boundary + 1
            continue
        close = find_matching(clean_body, boundary, "{", "}")
        if close == -1:
            errors.append(parse_error(source, absolute_body_start + boundary, "Could not find closing brace for modifier."))
            pos = boundary + 1
            continue
        modifiers[match.group(1)] = ModifierDef(match.group(1), header, clean_body[boundary + 1 : close], line)
        pos = close + 1
    return modifiers, errors


def parse_functions(clean_body: str, source: str, absolute_body_start: int) -> tuple[list[FunctionDef], list[dict[str, Any]]]:
    functions: list[FunctionDef] = []
    errors: list[dict[str, Any]] = []
    pos = 0
    while True:
        match = FUNC_RE.search(clean_body, pos)
        if not match:
            break
        open_paren = clean_body.find("(", match.start())
        close_paren = find_matching(clean_body, open_paren, "(", ")")
        line = line_for_pos(source, absolute_body_start + match.start())
        if close_paren == -1:
            errors.append(parse_error(source, absolute_body_start + open_paren, "Could not find closing parenthesis for function parameters."))
            pos = match.end()
            continue
        state, boundary = find_body_or_semicolon(clean_body, close_paren + 1)
        if state == "missing":
            errors.append(parse_error(source, absolute_body_start + match.start(), "Could not find function body or semicolon."))
            pos = close_paren + 1
            continue
        header = clean_body[match.start() : boundary]
        params = clean_body[open_paren + 1 : close_paren]
        after_params = clean_body[close_paren + 1 : boundary]
        tokens = set(IDENT_RE.findall(remove_balanced_keyword_groups(after_params, ["returns", "override"])))
        visibility = "external" if "external" in tokens else "public" if "public" in tokens else None
        state_changing = "view" not in tokens and "pure" not in tokens
        modifiers = parse_modifier_names(after_params)
        if state == "semicolon":
            pos = boundary + 1
            continue
        close = find_matching(clean_body, boundary, "{", "}")
        if close == -1:
            errors.append(parse_error(source, absolute_body_start + boundary, "Could not find closing brace for function body."))
            pos = boundary + 1
            continue
        functions.append(
            FunctionDef(
                name=match.group(1),
                header=header,
                params=params,
                body=clean_body[boundary + 1 : close],
                modifiers=modifiers,
                line=line,
                visibility=visibility,
                state_changing=state_changing,
                body_start=absolute_body_start + boundary + 1,
            )
        )
        pos = close + 1
    return functions, errors


def parse_error(source: str, pos: int, message: str) -> dict[str, Any]:
    return {
        "rule_id": RULE_PARSE,
        "name": RULE_PARSE_NAME,
        "severity": "ERROR",
        "status": "ERROR",
        "line": line_for_pos(source, pos),
        "message": message,
    }


def parse_source(path: Path, source: str) -> tuple[list[ContractDef], list[dict[str, Any]]]:
    clean = strip_comments_and_strings(source)
    contracts: list[ContractDef] = []
    errors: list[dict[str, Any]] = []
    pos = 0
    while True:
        match = DECL_RE.search(clean, pos)
        if not match:
            break
        kind = match.group(2)
        name = match.group(3)
        open_brace = clean.find("{", match.end())
        if open_brace == -1:
            error = parse_error(source, match.start(), f"Could not find opening brace for {kind} {name}.")
            error["file"] = str(path)
            errors.append(error)
            break
        semicolon = clean.find(";", match.end(), open_brace)
        if semicolon != -1:
            pos = semicolon + 1
            continue
        close_brace = find_matching(clean, open_brace, "{", "}")
        if close_brace == -1:
            error = parse_error(source, open_brace, f"Could not find closing brace for {kind} {name}.")
            error["file"] = str(path)
            errors.append(error)
            break
        header = clean[match.start() : open_brace]
        body_start = open_brace + 1
        body = clean[body_start:close_brace]
        modifiers, modifier_errors = parse_modifiers(body, source, body_start)
        functions, function_errors = parse_functions(body, source, body_start)
        for error in modifier_errors + function_errors:
            error["file"] = str(path)
            errors.append(error)
        contracts.append(
            ContractDef(
                path=path,
                kind=kind,
                name=name,
                bases=parse_bases(header),
                raw_segment=source[match.start() : close_brace + 1],
                clean_segment=clean[match.start() : close_brace + 1],
                raw_body=source[body_start:close_brace],
                clean_body=body,
                line=line_for_pos(source, match.start()),
                functions=functions,
                modifiers=modifiers,
            )
        )
        pos = close_brace + 1
    return contracts, errors


def collect_solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    if target.is_dir():
        return sorted(p for p in target.rglob("*.sol") if p.is_file())
    return []


def contract_intent_signals(contract: ContractDef) -> list[str]:
    signals: list[str] = []
    if re.search(r"Proxy(?:Actions|Lib)", contract.name):
        signals.append(f"contract name {contract.name!r} matches Proxy(Actions|Lib)")
    if re.search(r"Actions$", contract.name):
        signals.append(f"contract name {contract.name!r} ends with Actions")
    if re.search(r".*Delegate(?:Actions|Lib)", contract.name):
        signals.append(f"contract name {contract.name!r} matches .*Delegate(Actions|Lib)")
    raw = contract.raw_segment
    source_patterns = [
        (re.compile(r"\bDSProxy\b", re.I), "source mentions DSProxy"),
        (re.compile(r"\bproxy\s*\.\s*execute\b", re.I), "source mentions proxy.execute"),
        (re.compile(r"\bdelegatecall\b", re.I), "source mentions delegatecall"),
        (re.compile(r"must\s+be\s+called\s+through\s+a\s+proxy", re.I), "source says must be called through a proxy"),
    ]
    for pattern, label in source_patterns:
        if pattern.search(raw):
            signals.append(label)
    return signals


def self_identity_guard_signals(text: str, label: str) -> list[str]:
    if not GUARD_DETECTION_ENABLED:
        return []
    signals: list[str] = []
    names = sorted(set(GUARD_NAME_RE.findall(text)))
    for name in names:
        signals.append(f"{label} contains guard name {name}")
    for assignment in SELF_ASSIGN_RE.finditer(text):
        var_name = assignment.group(1)
        compare_re = re.compile(
            r"(?:address\s*\(\s*this\s*\)\s*(?:!=|==)\s*" + re.escape(var_name) + r"\b"
            r"|\b" + re.escape(var_name) + r"\s*(?:!=|==)\s*address\s*\(\s*this\s*\))"
        )
        if compare_re.search(text[assignment.end() :]) or compare_re.search(text[: assignment.start()]):
            signals.append(f"{label} compares immutable self variable {var_name}")
    return signals


def builtin_base_guard_signals(base_name: str) -> list[str]:
    if not GUARD_DETECTION_ENABLED:
        return []
    if BUILTIN_GUARD_BASE_RE.search(base_name):
        return [f"base {base_name} is treated as OpenZeppelin UUPSUpgradeable guard carrier"]
    return []


def inherited_guard_signals(
    contract: ContractDef,
    declarations: dict[str, ContractDef],
    visited: set[str] | None = None,
) -> list[str]:
    if visited is None:
        visited = set()
    signals: list[str] = []
    for base in contract.bases:
        if base in visited:
            continue
        visited.add(base)
        signals.extend(builtin_base_guard_signals(base))
        base_decl = declarations.get(base)
        if base_decl is None:
            continue
        signals.extend(self_identity_guard_signals(base_decl.clean_body, f"base contract {base}"))
        signals.extend(inherited_guard_signals(base_decl, declarations, visited))
    return dedupe(signals)


def find_modifier(contract: ContractDef, name: str, declarations: dict[str, ContractDef], visited: set[str] | None = None) -> ModifierDef | None:
    if name in contract.modifiers:
        return contract.modifiers[name]
    if visited is None:
        visited = set()
    for base in contract.bases:
        if base in visited:
            continue
        visited.add(base)
        base_decl = declarations.get(base)
        if base_decl is None:
            continue
        found = find_modifier(base_decl, name, declarations, visited)
        if found is not None:
            return found
    return None


def function_guard_signals(function: FunctionDef, contract: ContractDef, declarations: dict[str, ContractDef]) -> list[str]:
    signals = self_identity_guard_signals(function.header + "\n" + function.body, f"function {function.name}")
    for modifier_name in function.modifiers:
        modifier = find_modifier(contract, modifier_name, declarations)
        if modifier is None:
            if GUARD_DETECTION_ENABLED and GUARD_NAME_RE.fullmatch(modifier_name):
                signals.append(f"applied modifier {modifier_name} is guard-named")
            continue
        modifier_text = modifier.header + "\n" + modifier.body
        signals.extend(self_identity_guard_signals(modifier_text, f"modifier {modifier_name}"))
    return dedupe(signals)


def contract_guard_signals(contract: ContractDef, declarations: dict[str, ContractDef]) -> list[str]:
    signals = self_identity_guard_signals(contract.clean_body, f"contract {contract.name}")
    signals.extend(inherited_guard_signals(contract, declarations))
    return dedupe(signals)


def dedupe(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def extract_external_typed_calls(function: FunctionDef) -> list[ExternalCall]:
    calls: list[ExternalCall] = []
    pos = 0
    while True:
        match = EXTERNAL_TYPED_CALL_RE.search(function.body, pos)
        if not match:
            break
        open_paren = match.end() - 1
        close_paren = find_matching(function.body, open_paren, "(", ")")
        if close_paren == -1:
            pos = match.end()
            continue
        args_text = function.body[open_paren + 1 : close_paren]
        calls.append(
            ExternalCall(
                interface=match.group(1),
                target=" ".join(match.group(2).split()),
                method=match.group(3),
                args_text=args_text,
                args=split_top_level_commas(args_text),
                line=function.line + function.body.count("\n", 0, match.start()),
            )
        )
        pos = close_paren + 1
    return calls


def parse_address_parameters(params_text: str) -> dict[str, str]:
    params: dict[str, str] = {}
    unnamed_markers = {
        "address",
        "payable",
        "memory",
        "calldata",
        "storage",
        "uint",
        "uint256",
        "int",
        "int256",
        "bool",
        "bytes",
        "string",
    }
    for param in split_top_level_commas(params_text):
        tokens = IDENT_RE.findall(param)
        if not tokens or "address" not in tokens:
            continue
        name = tokens[-1]
        if name in unnamed_markers:
            continue
        params[name] = param.strip()
    return params


def is_explicit_principal_name(name: str) -> bool:
    normalized = name.strip("_").lower()
    if normalized in {"owner", "user", "account", "from"}:
        return True
    return any(normalized.endswith("_" + suffix) for suffix in ("owner", "user", "account", "from"))


def call_forwards_explicit_principal(function: FunctionDef, calls: list[ExternalCall]) -> tuple[bool, str | None]:
    principal_params = [name for name in parse_address_parameters(function.params) if is_explicit_principal_name(name)]
    for name in principal_params:
        identifier_re = re.compile(r"\b" + re.escape(name) + r"\b")
        for call in calls:
            if any(identifier_re.search(arg) for arg in call.args):
                return True, name
    return False, None


def severity_for_calls(calls: list[ExternalCall]) -> tuple[str, list[str]]:
    reasons: list[str] = []
    severity = "HIGH"
    for call in calls:
        if CRITICAL_METHOD_RE.search(call.method):
            severity = "CRITICAL"
            reasons.append(f"method {call.method} matches critical verb")
        if ADDRESS_THIS_RE.search(call.args_text):
            severity = "CRITICAL"
            reasons.append(f"method {call.method} forwards address(this)")
    return severity, dedupe(reasons)


def make_direct_diagnostic(
    contract: ContractDef,
    function: FunctionDef,
    calls: list[ExternalCall],
    intent_signals: list[str],
) -> dict[str, Any]:
    severity, reasons = severity_for_calls(calls)
    return {
        "rule_id": RULE_DIRECT,
        "name": RULE_DIRECT_NAME,
        "severity": severity,
        "status": "FINDING",
        "file": str(contract.path),
        "line": function.line,
        "contract": contract.name,
        "function": function.name,
        "intent_signals": intent_signals,
        "external_calls": [
            {
                "interface": call.interface,
                "target": call.target,
                "method": call.method,
                "line": call.line,
            }
            for call in calls
        ],
        "critical_reasons": reasons,
        "message": (
            f"{contract.name}.{function.name} is a delegatecall-intended proxy action reachable by direct CALL; "
            "the function forwards to an external typed call without using msg.sender or an explicit principal."
        ),
    }


def make_guard_diagnostic(
    contract: ContractDef,
    function: FunctionDef,
    calls: list[ExternalCall],
    intent_signals: list[str],
    guard_signals: list[str],
) -> dict[str, Any]:
    why = (
        f"{contract.name}.{function.name} otherwise matches the direct-call forwarding shape, "
        "but a direct-call guard was found."
    )
    return {
        "rule_id": RULE_GUARD,
        "name": RULE_GUARD_NAME,
        "severity": "INFO",
        "status": "SUPPRESSED",
        "file": str(contract.path),
        "line": function.line,
        "contract": contract.name,
        "function": function.name,
        "intent_signals": intent_signals,
        "guard_signals": guard_signals,
        "external_calls": [
            {
                "interface": call.interface,
                "target": call.target,
                "method": call.method,
                "line": call.line,
            }
            for call in calls
        ],
        "message": why,
        "why": why,
    }


def analyze_contract(contract: ContractDef, declarations: dict[str, ContractDef]) -> list[dict[str, Any]]:
    if contract.kind != "contract":
        return []
    intent_signals = contract_intent_signals(contract)
    if not intent_signals:
        return []
    diagnostics: list[dict[str, Any]] = []
    contract_guards = contract_guard_signals(contract, declarations)
    for function in contract.functions:
        if function.visibility not in {"external", "public"} or not function.state_changing:
            continue
        calls = extract_external_typed_calls(function)
        if not calls:
            continue
        if MSG_SENDER_RE.search(function.body):
            continue
        forwards_principal, _principal = call_forwards_explicit_principal(function, calls)
        if forwards_principal:
            continue
        guard_signals = dedupe(function_guard_signals(function, contract, declarations) + contract_guards)
        if guard_signals:
            diagnostics.append(make_guard_diagnostic(contract, function, calls, intent_signals, guard_signals))
        else:
            diagnostics.append(make_direct_diagnostic(contract, function, calls, intent_signals))
    return diagnostics


def scan(target: Path) -> dict[str, Any]:
    requested = target
    target = target.resolve()
    sol_files = collect_solidity_files(target)
    diagnostics: list[dict[str, Any]] = []
    if not sol_files:
        diagnostics.append(
            {
                "rule_id": RULE_NO_FILES,
                "name": RULE_NO_FILES,
                "severity": "ERROR",
                "status": "ERROR",
                "file": str(target),
                "line": 1,
                "message": f"No Solidity files found at {requested}.",
            }
        )
        return build_result(target, 0, diagnostics)

    declarations: dict[str, ContractDef] = {}
    parsed_contracts: list[ContractDef] = []
    for path in sol_files:
        try:
            source = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            diagnostics.append(
                {
                    "rule_id": RULE_PARSE,
                    "name": RULE_PARSE_NAME,
                    "severity": "ERROR",
                    "status": "ERROR",
                    "file": str(path),
                    "line": 1,
                    "message": f"Could not read source: {exc}",
                }
            )
            continue
        contracts, parse_errors = parse_source(path, source)
        parsed_contracts.extend(contracts)
        for contract in contracts:
            declarations.setdefault(contract.name, contract)
        diagnostics.extend(parse_errors)

    for contract in parsed_contracts:
        diagnostics.extend(analyze_contract(contract, declarations))

    return build_result(target, len(sol_files), diagnostics)


def build_result(target: Path, source_count: int, diagnostics: list[dict[str, Any]]) -> dict[str, Any]:
    blocking_severities = {"HIGH", "CRITICAL", "ERROR"}
    blocking = [d for d in diagnostics if d.get("severity") in blocking_severities]
    errors = [d for d in diagnostics if d.get("severity") == "ERROR"]
    direct_findings = [d for d in diagnostics if d.get("rule_id") == RULE_DIRECT]
    cleared = [d for d in diagnostics if d.get("status") == "SUPPRESSED"]
    findings = [d for d in diagnostics if d.get("status") != "SUPPRESSED"]
    sort_key = lambda d: (d.get("file", ""), d.get("line", 0), d.get("rule_id", ""))
    if source_count == 0:
        status = RULE_NO_FILES
    elif errors:
        status = "ERRORS_PRESENT"
    elif direct_findings:
        status = "FINDINGS_PRESENT"
    else:
        status = "SOURCES_CHECKED"
    return {
        "schema": "openwatch.findings.v1",
        "status": status,
        "scanned_path": str(target),
        "source_count": source_count,
        "finding_count": len(blocking),
        "high_or_critical_count": sum(1 for d in diagnostics if d.get("severity") in {"HIGH", "CRITICAL"}),
        "error_count": len(errors),
        "info_count": sum(1 for d in diagnostics if d.get("severity") == "INFO"),
        "diagnostic_count": len(diagnostics),
        "findings": sorted(findings, key=sort_key),
        "cleared": sorted(cleared, key=sort_key),
    }


def print_human(result: dict[str, Any], stream: Any = sys.stdout) -> None:
    print(f"status: {result['status']}", file=stream)
    print(f"source_count: {result['source_count']}", file=stream)
    print(f"finding_count: {result['finding_count']}", file=stream)
    print(f"high_or_critical_count: {result['high_or_critical_count']}", file=stream)
    print(f"error_count: {result['error_count']}", file=stream)
    print(f"info_count: {result['info_count']}", file=stream)
    if not result["findings"] and not result["cleared"]:
        print("SOURCES_CHECKED: no diagnostics emitted", file=stream)
        return
    for finding in result["findings"]:
        location = f"{finding.get('file', '<unknown>')}:{finding.get('line', 1)}"
        subject = ""
        if finding.get("contract"):
            subject = f" {finding['contract']}"
            if finding.get("function"):
                subject += f".{finding['function']}"
        print(
            f"{finding['severity']} {finding['rule_id']} {finding['name']} {location}{subject}: {finding['message']}",
            file=stream,
        )
        if finding.get("intent_signals"):
            print("  intent: " + "; ".join(finding["intent_signals"]), file=stream)
        if finding.get("guard_signals"):
            print("  guards: " + "; ".join(finding["guard_signals"]), file=stream)
        if finding.get("critical_reasons"):
            print("  critical: " + "; ".join(finding["critical_reasons"]), file=stream)
        if finding.get("external_calls"):
            calls = ", ".join(f"{c['interface']}({c['target']}).{c['method']}" for c in finding["external_calls"])
            print("  calls: " + calls, file=stream)
    for row in result["cleared"]:
        location = f"{row.get('file', '<unknown>')}:{row.get('line', 1)}"
        print(f"CLEARED {row['rule_id']} {location}: {row['why']}", file=stream)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Detect delegatecall-only proxy actions reachable by direct CALL.")
    parser.add_argument("path", help="Path to a Solidity file or directory to scan.")
    parser.add_argument("--json", action="store_true", help="Accepted as a no-op for compatibility.")
    parser.add_argument("--human", action="store_true", help="Emit the text report.")
    parser.add_argument("--enforce", action="store_true", help="Exit 1 on HIGH, CRITICAL, or ERROR diagnostics.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    target = Path(args.path).resolve()
    result = display_paths(scan(target), target, args.path)
    if args.human:
        print_human(result)
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    if args.enforce and result["finding_count"] > 0:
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
    raise SystemExit(main())
