#!/usr/bin/env python3
"""Detect identity-keyed guards protecting shared Solidity invariants."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


RULE_ID = "IDENTITY_KEYED_GUARD_ON_SHARED_INVARIANT"
RULE_TITLE = "Identity-keyed guard protects a shared invariant"


SHARED_PATTERNS: Sequence[Tuple[str, str]] = (
    ("pool spot price read (getSlot0)", r"\b(?:poolManager|manager|pm)\s*\.\s*getSlot0\s*\("),
    ("pool slot0 read", r"\bgetSlot0\s*\("),
    ("pool reserves read", r"\bgetReserves\s*\("),
    ("pool reserve variable", r"\b(?:reserve0|reserve1|reserves)\b"),
    ("totalSupply read", r"\btotalSupply\s*(?:\(|\b)"),
    ("totalAssets read", r"\btotalAssets\s*(?:\(|\b)"),
    ("contract ETH balance", r"\baddress\s*\(\s*this\s*\)\s*\.\s*balance\b"),
    ("contract token balance", r"\bbalanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)"),
    ("oracle read", r"\b(?:latestAnswer|latestRoundData|observe|consult)\s*\("),
    (
        "global accumulator",
        r"\b(?:global[A-Za-z0-9_]*|[A-Za-z0-9_]*Accumulator|accRewardPerShare|acc[A-Z][A-Za-z0-9_]*Per[A-Z][A-Za-z0-9_]*)\b",
    ),
)


@dataclass(frozen=True)
class CodeBlock:
    scope: str
    lookup_scopes: Tuple[str, ...]
    kind: str
    name: str
    header: str
    body: str
    header_start: int
    body_start: int
    body_end: int
    start_line: int


@dataclass(frozen=True)
class GuardEvidence:
    map_name: str
    key_expr: str
    key_kind: str
    time_source: str
    read_pos: int
    write_pos: int
    read_line: int
    write_line: int
    via: str
    modifier_name: Optional[str] = None


def normalize_key(expr: str) -> str:
    return re.sub(r"\s+", "", expr.strip())


def line_at(text: str, offset: int) -> int:
    offset = max(0, min(offset, len(text)))
    return text.count("\n", 0, offset) + 1


def line_text_at(text: str, offset: int) -> str:
    offset = max(0, min(offset, len(text)))
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    if end == -1:
        end = len(text)
    return text[start:end].strip()


def strip_comments(source: str) -> Tuple[str, Optional[str]]:
    out: List[str] = []
    i = 0
    quote: Optional[str] = None
    escape = False
    while i < len(source):
        ch = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""

        if quote:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = None
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            continue

        if ch == "/" and nxt == "/":
            out.extend("  ")
            i += 2
            while i < len(source) and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
            out.extend("  ")
            i += 2
            closed = False
            while i < len(source):
                if source[i] == "*" and i + 1 < len(source) and source[i + 1] == "/":
                    out.extend("  ")
                    i += 2
                    closed = True
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if not closed:
                return "".join(out), "unterminated block comment"
            continue

        out.append(ch)
        i += 1

    return "".join(out), None


def find_matching_delim(text: str, open_pos: int, opener: str, closer: str) -> int:
    depth = 0
    quote: Optional[str] = None
    escape = False
    i = open_pos
    while i < len(text):
        ch = text[i]
        if quote:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return i
            if depth < 0:
                return -1
        i += 1
    return -1


def contract_scopes(code: str) -> List[Tuple[str, int, int]]:
    scopes: List[Tuple[str, int, int]] = []
    pattern = re.compile(
        r"\b(?:(?:abstract)\s+)?(?:contract|library|interface)\s+"
        r"(?P<name>[A-Za-z_]\w*)[^;{]*\{"
    )
    for match in pattern.finditer(code):
        opening = code.find("{", match.start(), match.end())
        closing = find_matching_delim(code, opening, "{", "}")
        if closing != -1:
            scopes.append((f"{match.group('name')}@{match.start()}", opening, closing))
    return scopes


def scope_for_offset(scopes: Sequence[Tuple[str, int, int]], offset: int) -> str:
    containing = [scope for scope in scopes if scope[1] < offset < scope[2]]
    if not containing:
        return "<file>"
    return min(containing, key=lambda scope: scope[2] - scope[1])[0]


def inherited_scope_lookup(
    code: str, scopes: Sequence[Tuple[str, int, int]]
) -> Dict[str, Tuple[str, ...]]:
    name_to_scope = {scope[0].rsplit("@", 1)[0]: scope[0] for scope in scopes}
    direct_bases: Dict[str, Tuple[str, ...]] = {}
    pattern = re.compile(
        r"\b(?:(?:abstract)\s+)?(?:contract|library|interface)\s+"
        r"(?P<name>[A-Za-z_]\w*)(?P<tail>[^;{]*)\{"
    )
    for match in pattern.finditer(code):
        scope = f"{match.group('name')}@{match.start()}"
        inheritance = re.search(r"\bis\b(?P<bases>.*)", match.group("tail"), re.DOTALL)
        if not inheritance:
            direct_bases[scope] = ()
            continue
        parts: List[str] = []
        start = 0
        depth = 0
        bases = inheritance.group("bases")
        for index, char in enumerate(bases):
            if char == "(":
                depth += 1
            elif char == ")":
                depth = max(0, depth - 1)
            elif char == "," and depth == 0:
                parts.append(bases[start:index])
                start = index + 1
        parts.append(bases[start:])
        names: List[str] = []
        for item in parts:
            base = re.match(r"\s*([A-Za-z_]\w*)", item)
            if base:
                names.append(base.group(1))
        direct_bases[scope] = tuple(names)

    def resolve(scope: str, trail: frozenset[str]) -> Tuple[str, ...]:
        if scope in trail:
            return ()
        resolved = [scope]
        for base_name in direct_bases.get(scope, ()):
            base_scope = name_to_scope.get(base_name)
            if base_scope:
                resolved.extend(resolve(base_scope, trail | {scope}))
        return tuple(dict.fromkeys(resolved))

    return {scope[0]: resolve(scope[0], frozenset()) for scope in scopes}


def brace_error(code: str) -> Optional[str]:
    depth = 0
    quote: Optional[str] = None
    escape = False
    for i, ch in enumerate(code):
        if quote:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return f"unexpected closing brace at line {line_at(code, i)}"
    if depth != 0:
        return "unbalanced braces"
    return None


def find_header_body_open(code: str, start: int) -> Tuple[int, Optional[str]]:
    paren = 0
    bracket = 0
    quote: Optional[str] = None
    escape = False
    i = start
    while i < len(code):
        ch = code[i]
        if quote:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == ";" and paren == 0 and bracket == 0:
            return -1, None
        elif ch == "{" and paren == 0 and bracket == 0:
            return i, None
        i += 1
    return -1, "unterminated function or modifier header"


def extract_blocks(code: str) -> Tuple[List[CodeBlock], List[str]]:
    blocks: List[CodeBlock] = []
    errors: List[str] = []
    scopes = contract_scopes(code)
    lookup = inherited_scope_lookup(code, scopes)
    pattern = re.compile(r"\b(function|modifier)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
    for match in pattern.finditer(code):
        open_pos, err = find_header_body_open(code, match.end())
        if err:
            errors.append(f"{match.group(1)} {match.group(2)}: {err}")
            continue
        if open_pos == -1:
            continue
        close_pos = find_matching_delim(code, open_pos, "{", "}")
        if close_pos == -1:
            errors.append(f"{match.group(1)} {match.group(2)}: unbalanced body")
            continue
        scope = scope_for_offset(scopes, match.start())
        blocks.append(
            CodeBlock(
                scope=scope,
                lookup_scopes=lookup.get(scope, (scope,)),
                kind=match.group(1),
                name=match.group(2),
                header=code[match.start() : open_pos],
                body=code[open_pos + 1 : close_pos],
                header_start=match.start(),
                body_start=open_pos + 1,
                body_end=close_pos,
                start_line=line_at(code, match.start()),
            )
        )
    return blocks, errors


def mapping_names(code: str) -> List[str]:
    pattern = re.compile(
        r"\bmapping\s*\(\s*address(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*=>\s*"
        r"(?:u?int(?:\d+)?|bytes\d*)\s*\)\s*"
        r"(?:(?:public|private|internal|external)\s+)?"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*;",
        re.MULTILINE | re.DOTALL,
    )
    return sorted(set(pattern.findall(code)))


def address_params(header: str) -> List[str]:
    pattern = re.compile(
        r"\baddress(?:\s+payable)?(?:\s+(?:calldata|memory|storage))?\s+([A-Za-z_][A-Za-z0-9_]*)"
    )
    return sorted(set(pattern.findall(header)))


def classify_key(expr: str, params: Sequence[str]) -> Optional[str]:
    norm = normalize_key(expr)
    if norm == "tx.origin":
        return "tx.origin"
    if norm == "msg.sender":
        return "msg.sender"
    if norm in set(params):
        return "address parameter"
    return None


def iter_conditions(body: str) -> Iterable[Tuple[int, str, str]]:
    pattern = re.compile(r"\b(require|if)\s*\(")
    for match in pattern.finditer(body):
        open_pos = body.find("(", match.start())
        close_pos = find_matching_delim(body, open_pos, "(", ")")
        if close_pos == -1:
            continue
        yield match.start(), match.group(1), body[open_pos + 1 : close_pos]


def iter_map_refs(text: str, map_name: str) -> Iterable[Tuple[str, int]]:
    pattern = re.compile(r"\b" + re.escape(map_name) + r"\s*\[\s*([^\]]+?)\s*\]")
    for match in pattern.finditer(text):
        yield match.group(1), match.start()


def iter_writes(body: str, map_name: str) -> Iterable[Tuple[int, str, str]]:
    pattern = re.compile(
        r"\b"
        + re.escape(map_name)
        + r"\s*\[\s*([^\]]+?)\s*\]\s*=\s*([^;{}]*?\bblock\s*\.\s*(number|timestamp)[^;{}]*)",
        re.DOTALL,
    )
    for match in pattern.finditer(body):
        yield match.start(), match.group(1), "block." + match.group(3)


def detect_guards_in_body(
    source: str,
    body: str,
    body_start: int,
    maps: Sequence[str],
    params: Sequence[str],
    via: str,
    modifier_name: Optional[str] = None,
    require_placeholder: bool = False,
) -> List[GuardEvidence]:
    guards: List[GuardEvidence] = []
    placeholder_match = re.search(r"(?:^|[;\s])_\s*;", body)
    placeholder = placeholder_match.start() if placeholder_match else None

    for map_name in maps:
        writes = list(iter_writes(body, map_name))
        if not writes:
            continue
        for cond_pos, _keyword, expr in iter_conditions(body):
            if not re.search(r"\bblock\s*\.\s*(number|timestamp)\b", expr):
                continue
            for key_expr, _ref_pos in iter_map_refs(expr, map_name):
                key_kind = classify_key(key_expr, params)
                if key_kind is None:
                    continue
                key_norm = normalize_key(key_expr)
                time_match = re.search(r"\bblock\s*\.\s*(number|timestamp)\b", expr)
                time_source = "block." + time_match.group(1) if time_match else "block.number/timestamp"
                for write_pos, write_key, write_time in writes:
                    if normalize_key(write_key) != key_norm:
                        continue
                    if write_pos <= cond_pos:
                        continue
                    if require_placeholder:
                        if placeholder is None:
                            continue
                        if not (cond_pos < placeholder < write_pos):
                            continue
                    guards.append(
                        GuardEvidence(
                            map_name=map_name,
                            key_expr=key_expr.strip(),
                            key_kind=key_kind,
                            time_source=write_time or time_source,
                            read_pos=body_start + cond_pos,
                            write_pos=body_start + write_pos,
                            read_line=line_at(source, body_start + cond_pos),
                            write_line=line_at(source, body_start + write_pos),
                            via=via,
                            modifier_name=modifier_name,
                        )
                    )
                    break
    return dedupe_guards(guards)


def dedupe_guards(guards: Sequence[GuardEvidence]) -> List[GuardEvidence]:
    out: List[GuardEvidence] = []
    seen = set()
    for guard in guards:
        key = (
            guard.map_name,
            normalize_key(guard.key_expr),
            guard.read_line,
            guard.write_line,
            guard.modifier_name,
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(guard)
    return out


def find_shared_evidence(text: str, base_offset: int, source: str, limit: int = 4) -> List[Dict[str, object]]:
    evidence: List[Dict[str, object]] = []
    seen_labels = set()
    for label, pattern in SHARED_PATTERNS:
        match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
        if not match or label in seen_labels:
            continue
        absolute = base_offset + match.start()
        evidence.append(
            {
                "label": label,
                "line": line_at(source, absolute),
                "snippet": line_text_at(source, absolute),
            }
        )
        seen_labels.add(label)
        if len(evidence) >= limit:
            break
    return evidence


def function_uses_modifier(header: str, modifier_name: str) -> bool:
    return re.search(r"\b" + re.escape(modifier_name) + r"\b", header) is not None


def msg_sender_caveat() -> str:
    return (
        " For msg.sender-keying, be precise: this would have held against the SpiralHookV2 incident's "
        "constant attack contract, but the same key-scope mismatch is defeated when an attacker can rotate "
        "fresh caller contracts or otherwise rotate msg.sender while the protected invariant is shared."
    )


def finding_message(guard: GuardEvidence, shared: Sequence[Dict[str, object]], symbol: str) -> str:
    shared_labels = ", ".join(str(item["label"]) for item in shared) or "a shared/global quantity"
    msg = (
        f"Identity-keyed {guard.time_source} memo guard `{guard.map_name}[{guard.key_expr}]` protects "
        f"`{symbol}`, which depends on these shared values: {shared_labels}. The memo burns only the "
        f"{guard.key_kind} identity, "
        "so another identity can observe a fresh guard memo while the shared invariant remains changed."
    )
    if guard.key_kind == "msg.sender":
        msg += msg_sender_caveat()
    return msg


def make_finding(
    path: Path,
    guard: GuardEvidence,
    shared: Sequence[Dict[str, object]],
    symbol: str,
    confidence: str,
    evidence_kind: str,
) -> Dict[str, object]:
    return {
        "rule_id": RULE_ID,
        "title": RULE_TITLE,
        "severity": "HIGH",
        "confidence": confidence,
        "path": str(path),
        "line": guard.read_line,
        "guard_map": guard.map_name,
        "guard_key": guard.key_expr,
        "key_kind": guard.key_kind,
        "guard_via": guard.via,
        "modifier": guard.modifier_name,
        "guard_read_line": guard.read_line,
        "guard_write_line": guard.write_line,
        "guarded_symbol": symbol,
        "shared_evidence": list(shared),
        "evidence_kind": evidence_kind,
        "message": finding_message(guard, shared, symbol),
        "recommendation": (
            "Key the guard at the same scope as the invariant it protects, such as a contract-wide, pool-wide, "
            "or invariant-specific memo. If the action is truly per-user, keep the guard per-user but do not "
            "treat it as protection for shared pool/oracle/supply/balance state. Analyze spot-price oracle "
            "safety separately with spot-price-as-oracle-audit."
        ),
    }


def scan_actual_code(source: str, path: Path) -> Tuple[List[Dict[str, object]], List[str]]:
    code, comment_error = strip_comments(source)
    errors: List[str] = []
    if comment_error:
        errors.append(comment_error)

    brace = brace_error(code)
    if brace:
        errors.append(brace)

    scopes = contract_scopes(code)
    blocks, block_errors = extract_blocks(code)
    errors.extend(block_errors)

    maps_by_scope = {
        scope_name: mapping_names(code[opening + 1 : closing])
        for scope_name, opening, closing in scopes
    }
    maps_by_scope["<file>"] = mapping_names(code)
    findings: List[Dict[str, object]] = []

    modifier_definitions: set[Tuple[str, str]] = set()
    modifier_guards: Dict[Tuple[str, str], List[GuardEvidence]] = {}
    for block in blocks:
        if block.kind != "modifier":
            continue
        modifier_definitions.add((block.scope, block.name))
        block_maps = sorted(
            {
                map_name
                for scope in block.lookup_scopes
                for map_name in maps_by_scope.get(scope, [])
            }
        )
        guards = detect_guards_in_body(
            source=source,
            body=block.body,
            body_start=block.body_start,
            maps=block_maps,
            params=address_params(block.header),
            via="modifier",
            modifier_name=block.name,
            require_placeholder=True,
        )
        if guards:
            modifier_guards[(block.scope, block.name)] = guards

    for block in blocks:
        if block.kind != "function":
            continue
        shared = find_shared_evidence(block.body, block.body_start, source)
        if not shared:
            continue

        block_maps = sorted(
            {
                map_name
                for scope in block.lookup_scopes
                for map_name in maps_by_scope.get(scope, [])
            }
        )
        direct_guards = detect_guards_in_body(
            source=source,
            body=block.body,
            body_start=block.body_start,
            maps=block_maps,
            params=address_params(block.header),
            via="function",
        )
        for guard in direct_guards:
            findings.append(make_finding(path, guard, shared, block.name, "high", "source"))

        modifier_names = {name for _scope, name in modifier_definitions}
        for modifier_name in modifier_names:
            if not function_uses_modifier(block.header, modifier_name):
                continue
            for modifier_scope in block.lookup_scopes:
                key = (modifier_scope, modifier_name)
                if key not in modifier_definitions:
                    continue
                for guard in modifier_guards.get(key, []):
                    findings.append(make_finding(path, guard, shared, block.name, "high", "source"))
                break

    return dedupe_findings(findings), errors


def dedupe_findings(findings: Sequence[Dict[str, object]]) -> List[Dict[str, object]]:
    out: List[Dict[str, object]] = []
    seen = set()
    for finding in findings:
        key = (
            finding.get("path"),
            finding.get("guard_map"),
            finding.get("guard_key"),
            finding.get("guarded_symbol"),
            finding.get("line"),
            finding.get("evidence_kind"),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return out


def source_excerpt_fallback(source: str, path: Path, existing: Sequence[Dict[str, object]]) -> List[Dict[str, object]]:
    existing_keys = {
        (item.get("guard_map"), normalize_key(str(item.get("guard_key", "")))) for item in existing
    }
    findings: List[Dict[str, object]] = []
    seen = set()
    ref_pattern = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(tx\s*\.\s*origin|msg\s*\.\s*sender)\s*\]")

    for match in ref_pattern.finditer(source):
        map_name = match.group(1)
        key_expr = match.group(2)
        key_norm = normalize_key(key_expr)
        if (map_name, key_norm) in existing_keys or (map_name, key_norm) in seen:
            continue

        start = max(0, match.start() - 700)
        end = min(len(source), match.end() + 1000)
        window = source[start:end]

        if not re.search(r"\bblock\s*\.\s*(number|timestamp)\b", window):
            continue
        if not re.search(r"\b(?:require|if|revert|modifier|guard|same[- ]block|burns?|stamped?)\b", window, re.I):
            continue
        assignment_pattern = (
            r"\b"
            + re.escape(map_name)
            + r"\s*\[\s*"
            + re.escape(key_expr).replace(r"\ ", r"\s*")
            + r"\s*\]\s*=\s*[^;\n]*block\s*\.\s*(?:number|timestamp)"
        )
        if not re.search(assignment_pattern, window, re.DOTALL):
            if not re.search(r"\b(?:writes?|stamped?|burned?)\b", window, re.I):
                continue

        shared = find_shared_evidence(source, 0, source)
        if not shared:
            continue

        time_match = re.search(r"\bblock\s*\.\s*(number|timestamp)\b", window)
        time_source = "block." + time_match.group(1) if time_match else "block.number/timestamp"
        guard = GuardEvidence(
            map_name=map_name,
            key_expr=key_expr,
            key_kind=key_norm,
            time_source=time_source,
            read_pos=match.start(),
            write_pos=match.start(),
            read_line=line_at(source, match.start()),
            write_line=line_at(source, match.start()),
            via="source excerpt or incident reconstruction",
            modifier_name=None,
        )
        finding = make_finding(
            path=path,
            guard=guard,
            shared=shared,
            symbol="embedded vulnerable guard/source excerpt",
            confidence="medium",
            evidence_kind="source_excerpt_or_incident_reconstruction",
        )
        finding["message"] += (
            " This finding is based on an embedded source excerpt or incident reconstruction in a Solidity "
            "artifact, not on a complete vulnerable contract body in this file."
        )
        findings.append(finding)
        seen.add((map_name, key_norm))

    return findings


def collect_solidity_files(paths: Sequence[str]) -> Tuple[List[Path], List[str]]:
    files: List[Path] = []
    errors: List[str] = []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            errors.append(f"path does not exist: {raw}")
            continue
        if path.is_file():
            if path.suffix == ".sol":
                files.append(path)
            continue
        if path.is_dir():
            for root, _dirs, names in os.walk(path):
                for name in names:
                    if name.endswith(".sol"):
                        files.append(Path(root) / name)
            continue
        errors.append(f"path is neither file nor directory: {raw}")
    return sorted(set(files)), errors


def scan_paths(paths: Sequence[str]) -> Dict[str, object]:
    files, path_errors = collect_solidity_files(paths)
    findings: List[Dict[str, object]] = []
    errors: List[Dict[str, object]] = [{"path": None, "error": err} for err in path_errors]

    if not files:
        summary = build_summary("NO_SOLIDITY_FILES_FOUND", "ERROR", 0, 0, len(errors) or 1)
        if not errors:
            errors.append({"path": None, "error": "no Solidity files found"})
        return build_output(summary, [], errors)

    for path in files:
        try:
            source = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            errors.append({"path": str(path), "error": f"UTF-8 decode failed: {exc}"})
            continue
        except OSError as exc:
            errors.append({"path": str(path), "error": f"read failed: {exc}"})
            continue

        file_findings, file_errors = scan_actual_code(source, path)
        file_findings.extend(source_excerpt_fallback(source, path, file_findings))
        findings.extend(file_findings)
        for err in file_errors:
            errors.append({"path": str(path), "error": err})

    findings = dedupe_findings(findings)
    if findings:
        summary = build_summary("FINDINGS_REPORTED", "HIGH", len(files), len(findings), len(errors))
    elif errors:
        summary = build_summary("UNPARSEABLE", "ERROR", len(files), 0, len(errors))
    else:
        summary = build_summary("NO_FINDINGS", "CHECKED", len(files), 0, 0)
    return build_output(summary, findings, errors)


def build_summary(
    status: str, severity: str, files_scanned: int, finding_count: int, error_count: int
) -> Dict[str, object]:
    return {
        "status": status,
        "severity": severity,
        "files_scanned": files_scanned,
        "finding_count": finding_count,
        "error_count": error_count,
        "rule_id": RULE_ID,
    }


def summary_block(summary: Dict[str, object]) -> str:
    return json.dumps(summary, sort_keys=True, separators=(",", ":"))


def build_output(
    summary: Dict[str, object], findings: Sequence[Dict[str, object]], errors: Sequence[Dict[str, object]]
) -> Dict[str, object]:
    block = summary_block(summary)
    return {
        "schema": "openwatch.findings.v1",
        "summary_block": block,
        "summary": summary,
        "status": summary["status"],
        "findings": list(findings),
        "errors": list(errors),
        "summary_tail": dict(summary),
        "summary_block_tail": block,
    }


def emit_human(output: Dict[str, object]) -> str:
    lines: List[str] = [str(output["summary_block"])]
    for finding in output["findings"]:
        lines.append("")
        lines.append(f"{finding['severity']} {finding['rule_id']} {finding['path']}:{finding['line']}")
        lines.append(str(finding["message"]))
        for item in finding.get("shared_evidence", []):
            lines.append(f"  shared: line {item['line']}: {item['label']}")
    for err in output["errors"]:
        lines.append("")
        lines.append(f"ERROR {err.get('path')}: {err.get('error')}")
    lines.append("")
    lines.append(str(output["summary_block"]))
    return "\n".join(lines)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", help="Solidity files or directories to scan")
    parser.add_argument("--human", action="store_true", help="emit a human-readable report")
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="exit 1 when HIGH findings or ERROR statuses are present",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    output = scan_paths(args.paths)
    if args.human:
        print(emit_human(output))
    else:
        print(json.dumps(output, indent=2, sort_keys=False))

    summary = output["summary"]
    if args.enforce and summary["severity"] in {"HIGH", "ERROR"}:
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
    sys.exit(main(sys.argv[1:]))
