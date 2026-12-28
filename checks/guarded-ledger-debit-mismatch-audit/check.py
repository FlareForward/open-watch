#!/usr/bin/env python3
"""Read-only Solidity detector for guarded debits on a different ledger."""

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
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


SCHEMA_VERSION = "openwatch.findings.v1"
DETECTOR_NAME = "guarded-ledger-debit-mismatch-audit"
BUG_CLASS = "DEBIT_GUARDED_ON_A_DIFFERENT_LEDGER"
RULE_OTHER = "UNCHECKED_DEBIT_GUARDED_ON_OTHER_LEDGER"
RULE_UNGUARDED = "UNCHECKED_DEBIT_UNGUARDED"
UINT_RE = r"uint(?:\d{0,3})?"
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def strip_comments_and_strings(src: str) -> str:
    out: List[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out.extend([" ", " "])
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            if i < n:
                out.append("\n")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.extend([" ", " "])
            i += 2
            while i < n:
                if src[i] == "\n":
                    out.append("\n")
                    i += 1
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    out.extend([" ", " "])
                    i += 2
                    break
                else:
                    out.append(" ")
                    i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(" ")
            i += 1
            escaped = False
            while i < n:
                cur = src[i]
                if cur == "\n":
                    out.append("\n")
                    i += 1
                    escaped = False
                    continue
                out.append(" ")
                if escaped:
                    escaped = False
                elif cur == "\\":
                    escaped = True
                elif cur == quote:
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def line_at(src: str, pos: int) -> int:
    return src.count("\n", 0, max(0, pos)) + 1


def find_matching(src: str, open_pos: int, open_ch: str, close_ch: str) -> Optional[int]:
    depth = 0
    for i in range(open_pos, len(src)):
        if src[i] == open_ch:
            depth += 1
        elif src[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return None


def strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    changed = True
    while changed and s.startswith("(") and s.endswith(")"):
        changed = False
        close = find_matching(s, 0, "(", ")")
        if close == len(s) - 1:
            s = s[1:-1].strip()
            changed = True
    return s


def norm_expr(expr: str) -> str:
    return re.sub(r"\s+", "", strip_outer_parens(expr))


def parse_version(raw: str) -> Tuple[int, int, int]:
    parts = [int(p) for p in raw.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def pragma_allows_overflow(expr: str) -> bool:
    """Return true when a pragma range can select a pre-0.8 compiler."""
    if not expr:
        return False
    pre08 = (0, 8, 0)
    for segment in re.split(r"\|\|", expr):
        segment = segment.strip()
        if not segment:
            continue
        for op, ver in re.findall(r"([\^~])\s*(\d+\.\d+(?:\.\d+)?)", segment):
            if parse_version(ver) < pre08:
                return True
        clean = re.sub(r"[\^~]\s*\d+\.\d+(?:\.\d+)?", " ", segment)
        constraints = re.findall(r"(<=|>=|<|>|=)?\s*(\d+\.\d+(?:\.\d+)?)", clean)
        if not constraints:
            continue
        lower = (0, 0, 0)
        exact_versions: List[Tuple[int, int, int]] = []
        for op, ver_raw in constraints:
            ver = parse_version(ver_raw)
            op = op or "="
            if op == "=":
                exact_versions.append(ver)
            elif op in (">=", ">"):
                if ver > lower:
                    lower = ver
        if exact_versions:
            if any(ver < pre08 for ver in exact_versions):
                return True
            continue
        if lower < pre08:
            return True
    return False


def read_pragma(src: str) -> str:
    match = re.search(r"\bpragma\s+solidity\s+([^;]+);", src)
    return match.group(1).strip() if match else ""


def find_functions(stripped: str) -> List[Dict[str, Any]]:
    funcs: List[Dict[str, Any]] = []
    pattern = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*([^;{}]*)\{", re.S)
    for match in pattern.finditer(stripped):
        open_pos = stripped.find("{", match.start(), match.end())
        close_pos = find_matching(stripped, open_pos, "{", "}")
        if close_pos is None:
            continue
        header = stripped[match.start():open_pos]
        tail = match.group(2) or ""
        visibility = "public"
        for candidate in ("external", "public", "internal", "private"):
            if re.search(rf"\b{candidate}\b", tail):
                visibility = candidate
                break
        funcs.append(
            {
                "name": match.group(1),
                "start": match.start(),
                "body_start": open_pos + 1,
                "body_end": close_pos,
                "end": close_pos + 1,
                "header": header,
                "visibility": visibility,
            }
        )
    return funcs


def blank_ranges(src: str, ranges: Sequence[Tuple[int, int]]) -> str:
    chars = list(src)
    for start, end in ranges:
        for i in range(start, min(end, len(chars))):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def parse_state_ledgers(stripped: str, funcs: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    top_level = blank_ranges(stripped, [(f["start"], f["end"]) for f in funcs])
    ledgers: Dict[str, Dict[str, Any]] = {}
    structs: Dict[str, List[str]] = {}

    for match in re.finditer(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*?)\}", top_level, re.S):
        fields: List[str] = []
        for field in re.finditer(rf"\b{UINT_RE}\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:;|=)", match.group(2)):
            fields.append(field.group(1))
        if fields:
            structs[match.group(1)] = fields

    tail = r"\s+(?:(?:public|private|internal|external|constant|immutable|override)\s+)*([A-Za-z_][A-Za-z0-9_]*)\s*(?:;|=)"

    nested_re = re.compile(
        rf"\bmapping\s*\(\s*address\s*=>\s*mapping\s*\(\s*address\s*=>\s*{UINT_RE}\s*\)\s*\){tail}",
        re.S,
    )
    for match in nested_re.finditer(top_level):
        name = match.group(1)
        ledgers[name] = {"id": name, "base": name, "kind": "mapping2", "keys": 2, "field": None}

    direct_re = re.compile(rf"\bmapping\s*\(\s*address\s*=>\s*{UINT_RE}\s*\){tail}", re.S)
    for match in direct_re.finditer(top_level):
        name = match.group(1)
        if name not in ledgers:
            ledgers[name] = {"id": name, "base": name, "kind": "mapping1", "keys": 1, "field": None}

    struct_re = re.compile(rf"\bmapping\s*\(\s*address\s*=>\s*([A-Za-z_][A-Za-z0-9_]*)\s*\){tail}", re.S)
    for match in struct_re.finditer(top_level):
        struct_name = match.group(1)
        name = match.group(2)
        if struct_name not in structs:
            continue
        for field in structs[struct_name]:
            ledger_id = f"{name}.{field}"
            ledgers[ledger_id] = {
                "id": ledger_id,
                "base": name,
                "kind": "struct_field",
                "keys": 1,
                "field": field,
                "struct": struct_name,
            }

    return ledgers


def parse_bracket_keys(s: str, pos: int) -> Tuple[List[str], int]:
    keys: List[str] = []
    n = len(s)
    while pos < n:
        while pos < n and s[pos].isspace():
            pos += 1
        if pos >= n or s[pos] != "[":
            break
        close = find_matching(s, pos, "[", "]")
        if close is None:
            break
        keys.append(norm_expr(s[pos + 1:close]))
        pos = close + 1
    return keys, pos


def parse_ledger_ref(expr: str, ledgers: Dict[str, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    s = strip_outer_parens(expr).strip()
    match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", s)
    if not match:
        return None
    base = match.group(1)
    keys, pos = parse_bracket_keys(s, match.end())
    while pos < len(s) and s[pos].isspace():
        pos += 1
    field = None
    if pos < len(s) and s[pos] == ".":
        pos += 1
        while pos < len(s) and s[pos].isspace():
            pos += 1
        field_match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", s[pos:])
        if field_match:
            field = field_match.group(1)
            pos += field_match.end()
    if s[pos:].strip():
        return None

    if field is not None:
        ledger_id = f"{base}.{field}"
        ledger = ledgers.get(ledger_id)
        if ledger and len(keys) == ledger["keys"]:
            return {"ledger": ledger, "ledger_id": ledger_id, "base": base, "field": field, "keys": tuple(keys), "text": s}
        return None

    ledger = ledgers.get(base)
    if ledger and len(keys) == ledger["keys"]:
        return {"ledger": ledger, "ledger_id": base, "base": base, "field": None, "keys": tuple(keys), "text": s}
    return None


def split_top_level_minus(expr: str) -> Optional[Tuple[str, str]]:
    depth_paren = 0
    depth_bracket = 0
    for i, ch in enumerate(expr):
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
        elif ch == "-" and depth_paren == 0 and depth_bracket == 0 and i > 0:
            return expr[:i], expr[i + 1:]
    return None


def iter_semicolon_statements(body: str, body_abs: int) -> Iterable[Tuple[int, str]]:
    start = 0
    for i, ch in enumerate(body):
        if ch in "{}":
            start = i + 1
        elif ch == ";":
            yield body_abs + start, body[start:i + 1]
            start = i + 1


def parse_debit(stmt: str, ledgers: Dict[str, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    text = stmt.strip()
    if ".sub(" in text or "SafeMath.sub" in text:
        return None
    core = text[:-1].strip() if text.endswith(";") else text
    if "-=" in core:
        lhs, amount = core.split("-=", 1)
        ref = parse_ledger_ref(lhs, ledgers)
        if not ref:
            return None
        return {"lhs": lhs.strip(), "amount": amount.strip(), "ref": ref, "form": "-="}
    if "=" not in core:
        return None
    lhs, rhs = core.split("=", 1)
    ref = parse_ledger_ref(lhs, ledgers)
    if not ref:
        return None
    minus = split_top_level_minus(rhs)
    if not minus:
        return None
    rhs_left, amount = minus
    if norm_expr(rhs_left) != norm_expr(lhs):
        return None
    return {"lhs": lhs.strip(), "amount": amount.strip(), "ref": ref, "form": "="}


def find_unchecked_ranges(stripped: str, body: str, body_abs: int) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    for match in re.finditer(r"\bunchecked\s*\{", body):
        open_abs = body_abs + match.end() - 1
        close_abs = find_matching(stripped, open_abs, "{", "}")
        if close_abs is not None:
            ranges.append((open_abs, close_abs))
    return ranges


def in_ranges(pos: int, ranges: Sequence[Tuple[int, int]]) -> bool:
    return any(start <= pos <= end for start, end in ranges)


def find_matching_paren_from_call(src: str, call_start: int, name: str) -> Optional[Tuple[int, int]]:
    open_pos = src.find("(", call_start + len(name))
    if open_pos == -1:
        return None
    close_pos = find_matching(src, open_pos, "(", ")")
    if close_pos is None:
        return None
    return open_pos, close_pos


def split_top_level_comma(s: str) -> str:
    depth_paren = 0
    depth_bracket = 0
    for i, ch in enumerate(s):
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
        elif ch == "," and depth_paren == 0 and depth_bracket == 0:
            return s[:i]
    return s


def split_logical_atoms(cond: str) -> List[str]:
    atoms: List[str] = []
    start = 0
    depth_paren = 0
    depth_bracket = 0
    i = 0
    while i < len(cond):
        ch = cond[i]
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
        elif depth_paren == 0 and depth_bracket == 0 and cond[i:i + 2] in ("&&", "||"):
            atoms.append(cond[start:i])
            i += 2
            start = i
            continue
        i += 1
    atoms.append(cond[start:])
    return atoms


def split_comparison(atom: str) -> Optional[Tuple[str, str, str]]:
    s = strip_outer_parens(atom).strip()
    depth_paren = 0
    depth_bracket = 0
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
        elif depth_paren == 0 and depth_bracket == 0:
            for op in (">=", "<=", ">", "<"):
                if s.startswith(op, i):
                    return s[:i], op, s[i + len(op):]
        i += 1
    return None


def guard_refs_from_condition(
    cond: str,
    kind: str,
    ledgers: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    stripped = strip_outer_parens(cond).strip()
    if kind == "if_revert" and stripped.startswith("!"):
        inner = stripped[1:].strip()
        if inner.startswith("(") and inner.endswith(")"):
            return guard_refs_from_condition(inner[1:-1], "require", ledgers)

    for atom in split_logical_atoms(stripped):
        comparison = split_comparison(atom)
        if not comparison:
            continue
        left, op, right = comparison
        left_ref = parse_ledger_ref(left, ledgers)
        right_ref = parse_ledger_ref(right, ledgers)
        if kind == "require":
            if op == ">=" and left_ref:
                out.append({"ref": left_ref, "amount": right.strip(), "condition": atom.strip(), "kind": kind})
            elif op == "<=" and right_ref:
                out.append({"ref": right_ref, "amount": left.strip(), "condition": atom.strip(), "kind": kind})
        elif kind == "if_revert":
            if op == "<" and left_ref:
                out.append({"ref": left_ref, "amount": right.strip(), "condition": atom.strip(), "kind": kind})
            elif op == ">" and right_ref:
                out.append({"ref": right_ref, "amount": left.strip(), "condition": atom.strip(), "kind": kind})
    return out


def collect_guards(body: str, body_abs: int, ledgers: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    guards: List[Dict[str, Any]] = []
    for match in re.finditer(r"\brequire\s*\(", body):
        parens = find_matching_paren_from_call(body, match.start(), "require")
        if not parens:
            continue
        open_pos, close_pos = parens
        cond = split_top_level_comma(body[open_pos + 1:close_pos])
        for guard in guard_refs_from_condition(cond, "require", ledgers):
            guard["pos"] = body_abs + match.start()
            guards.append(guard)

    for match in re.finditer(r"\bif\s*\(", body):
        parens = find_matching_paren_from_call(body, match.start(), "if")
        if not parens:
            continue
        open_pos, close_pos = parens
        after = body[close_pos + 1:close_pos + 200]
        compact_after = after.lstrip()
        is_revert = compact_after.startswith("revert") or compact_after.startswith("{") and re.match(r"\{\s*revert\b", compact_after, re.S)
        if not is_revert:
            continue
        cond = body[open_pos + 1:close_pos]
        for guard in guard_refs_from_condition(cond, "if_revert", ledgers):
            guard["pos"] = body_abs + match.start()
            guards.append(guard)
    return guards


def collect_aliases(before: str) -> Dict[str, str]:
    aliases: Dict[str, str] = {}
    decl = re.compile(rf"\b(?:{UINT_RE}|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);")
    assign = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);")
    for regex in (decl, assign):
        for match in regex.finditer(before):
            lhs = match.group(1)
            rhs = norm_expr(match.group(2))
            if IDENT_RE.match(lhs) and IDENT_RE.match(rhs):
                aliases[lhs] = rhs
    return aliases


def resolve_alias(expr: str, aliases: Dict[str, str]) -> str:
    current = norm_expr(expr)
    seen = set()
    while current in aliases and current not in seen:
        seen.add(current)
        current = aliases[current]
    return current


def amount_matches(guard_amount: str, debit_amount: str, aliases: Dict[str, str]) -> bool:
    return resolve_alias(guard_amount, aliases) == resolve_alias(debit_amount, aliases)


def helper_downgrade(func: Dict[str, Any]) -> bool:
    return func["visibility"] in ("internal", "private") or func["name"].startswith("_beforeTokenTransfer")


def analyze_file(path: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        original = fh.read()
    stripped = strip_comments_and_strings(original)
    pragma = read_pragma(stripped)
    pragma_unsafe = pragma_allows_overflow(pragma)
    funcs = find_functions(stripped)
    ledgers = parse_state_ledgers(stripped, funcs)
    findings: List[Dict[str, Any]] = []

    for func in funcs:
        body_abs = func["body_start"]
        body = stripped[func["body_start"]:func["body_end"]]
        unchecked_ranges = find_unchecked_ranges(stripped, body, body_abs)
        guards = collect_guards(body, body_abs, ledgers)

        for stmt_abs, stmt in iter_semicolon_statements(body, body_abs):
            debit = parse_debit(stmt, ledgers)
            if not debit:
                continue
            lexically_unchecked = in_ranges(stmt_abs, unchecked_ranges)
            if not pragma_unsafe and not lexically_unchecked:
                continue

            aliases = collect_aliases(stripped[body_abs:stmt_abs])
            guards_before = [g for g in guards if g["pos"] < stmt_abs and amount_matches(g["amount"], debit["amount"], aliases)]
            same_ledger = [
                g for g in guards_before
                if g["ref"]["ledger_id"] == debit["ref"]["ledger_id"] and g["ref"]["keys"] == debit["ref"]["keys"]
            ]
            if same_ledger:
                continue

            same_key_other = [
                g for g in guards_before
                if g["ref"]["ledger_id"] != debit["ref"]["ledger_id"] and g["ref"]["keys"] == debit["ref"]["keys"]
            ]
            if same_key_other:
                guard = same_key_other[0]
                downgraded = helper_downgrade(func)
                severity = "MEDIUM" if downgraded else "HIGH"
                rule = RULE_OTHER
                finding = make_finding(
                    path,
                    original,
                    stmt_abs,
                    func,
                    pragma,
                    debit,
                    rule,
                    severity,
                    guard=guard,
                    unsafe_reason="unchecked block" if lexically_unchecked else "pre-0.8 pragma range",
                    downgraded=downgraded,
                )
                findings.append(finding)
            elif not guards_before:
                finding = make_finding(
                    path,
                    original,
                    stmt_abs,
                    func,
                    pragma,
                    debit,
                    RULE_UNGUARDED,
                    "MEDIUM",
                    guard=None,
                    unsafe_reason="unchecked block" if lexically_unchecked else "pre-0.8 pragma range",
                    downgraded=False,
                )
                findings.append(finding)

    meta = {"pragma": pragma, "balance_ledgers": sorted(ledgers.keys()), "functions": len(funcs)}
    return findings, meta


def make_finding(
    path: str,
    original: str,
    stmt_abs: int,
    func: Dict[str, Any],
    pragma: str,
    debit: Dict[str, Any],
    rule: str,
    severity: str,
    guard: Optional[Dict[str, Any]],
    unsafe_reason: str,
    downgraded: bool,
) -> Dict[str, Any]:
    line = line_at(original, stmt_abs)
    ref = debit["ref"]
    finding_id = f"{rule}:{os.path.abspath(path)}:{line}:{func['name']}:{ref['ledger_id']}"
    evidence: Dict[str, Any] = {
        "debit": {
            "ledger": ref["ledger_id"],
            "key": list(ref["keys"]),
            "amount": debit["amount"].strip(),
            "form": debit["form"],
            "line": line,
        },
        "unsafe_arithmetic": unsafe_reason,
    }
    if guard:
        evidence["guard"] = {
            "ledger": guard["ref"]["ledger_id"],
            "key": list(guard["ref"]["keys"]),
            "amount": guard["amount"].strip(),
            "condition": guard["condition"].strip(),
            "line": line_at(original, guard["pos"]),
        }
    if downgraded:
        evidence["downgrade"] = "internal/private helper or _beforeTokenTransfer-style hook"

    if guard:
        why = (
            f"Function `{func['name']}` checks `{guard['ref']['ledger_id']}` but subtracts from "
            f"`{ref['ledger_id']}` under {unsafe_reason}, so the checked balance may not cover "
            "the ledger that is actually debited."
        )
    else:
        why = (
            f"Function `{func['name']}` subtracts from `{ref['ledger_id']}` under {unsafe_reason} "
            "without a visible sufficiency check on that balance."
        )

    return {
        "id": finding_id,
        "schema": SCHEMA_VERSION,
        "rule_id": rule,
        "class": BUG_CLASS,
        "severity": severity,
        "file": os.path.abspath(path),
        "line": line,
        "function": func["name"],
        "pragma": pragma,
        "why": why,
        "evidence": evidence,
    }


def iter_solidity_files(target: str) -> List[str]:
    target = os.path.abspath(target)
    if os.path.isfile(target):
        return [target]
    files: List[str] = []
    for root, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "lib", "out", "cache")]
        for name in names:
            if name.endswith(".sol"):
                files.append(os.path.join(root, name))
    return sorted(files)


def emit_human_summary(findings: Sequence[Dict[str, Any]], files_scanned: int) -> None:
    if not findings:
        print(f"{DETECTOR_NAME}: 0 findings across {files_scanned} Solidity file(s)", file=sys.stderr)
        return
    highs = sum(1 for f in findings if f["severity"] == "HIGH")
    mediums = sum(1 for f in findings if f["severity"] == "MEDIUM")
    print(
        f"{DETECTOR_NAME}: {len(findings)} finding(s) across {files_scanned} Solidity file(s); "
        f"HIGH={highs} MEDIUM={mediums}",
        file=sys.stderr,
    )
    for finding in findings:
        print(
            f"[{finding['severity']}] {finding['rule_id']} "
            f"{finding['file']}:{finding['line']} in {finding['function']}",
            file=sys.stderr,
        )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Detect unchecked debits guarded by a different balance ledger.")
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument("--enforce", action="store_true", help="exit non-zero when a HIGH finding exists")
    args = parser.parse_args(argv)

    files = iter_solidity_files(args.target)
    findings: List[Dict[str, Any]] = []
    file_meta: Dict[str, Any] = {}
    errors: List[str] = []
    if not files:
        errors.append("no Solidity files found")
    for path in files:
        file_findings, meta = analyze_file(path)
        findings.extend(file_findings)
        file_meta[os.path.abspath(path)] = meta

    doc = {
        "schema": SCHEMA_VERSION,
        "detector": DETECTOR_NAME,
        "class": BUG_CLASS,
        "status": "error" if errors else ("fail" if findings else "pass"),
        "target": os.path.abspath(args.target),
        "summary": {
            "files_scanned": len(files),
            "findings": len(findings),
            "high": sum(1 for f in findings if f["severity"] == "HIGH"),
            "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        },
        "metadata": {"files": file_meta},
        "findings": findings,
        "errors": errors,
    }
    doc = display_paths(doc, os.path.abspath(args.target), args.target)
    print(json.dumps(doc, indent=2, sort_keys=True))
    emit_human_summary(doc["findings"], len(files))
    if errors:
        return 1
    if args.enforce and any(f["severity"] == "HIGH" for f in findings):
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
