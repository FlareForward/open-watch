#!/usr/bin/env python3
"""Offline detector for NAV-inclusive decommissioned Solidity components."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


DETECTOR = "nav-inclusive-decommissioned-component-audit"
VULN_CLASS = "nav-inclusive-decommissioned-component"
SCHEMA = "openwatch.findings.v1"

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
FUNC_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
COLLECTION_ARRAY_RE = re.compile(
    r"\b(?:address|I[A-Za-z_][A-Za-z0-9_]*|[A-Z][A-Za-z0-9_]*)\s*\[\s*\]\s*"
    r"(?:public|private|internal|external)?\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*;",
    re.M,
)
COLLECTION_SET_RE = re.compile(
    r"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:AddressSet|EnumerableAddressSet|Set)\s+"
    r"(?:public|private|internal)?\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*;",
    re.M,
)
STORAGE_ACCESS_RE = re.compile(
    r"\b(?P<base>[A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(?P<key>[^\]\n;]+?)\s*\]"
    r"(?:\s*\.\s*(?P<field>[A-Za-z_][A-Za-z0-9_]*))?"
)
ASSIGN_RE = re.compile(
    r"(?P<ref>\b[A-Za-z_][A-Za-z0-9_]*\s*\[\s*[^\]\n;]+?\s*\]"
    r"(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)?)\s*=\s*(?P<rhs>[^;{}]+);",
    re.S,
)
DELETE_RE = re.compile(
    r"\bdelete\s+(?P<ref>\b[A-Za-z_][A-Za-z0-9_]*\s*\[\s*[^\]\n;]+?\s*\]"
    r"(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)?)\s*;",
    re.S,
)
REQUIRE_IF_RE = re.compile(r"\b(?:require|assert|if)\s*\(", re.M)
LOOP_RE = re.compile(r"\b(?:for|while)\s*\(", re.M)
CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
EXCLUDED_DIRS = {".git", "node_modules", "out", "cache", "artifacts", "broadcast", "coverage", "lib"}
QUALIFIER_WORDS = {
    "public",
    "external",
    "internal",
    "private",
    "view",
    "pure",
    "payable",
    "virtual",
    "override",
    "returns",
    "return",
    "memory",
    "storage",
    "calldata",
}
DISABLING_LITERAL_RE = re.compile(r"^(?:0|false)$", re.I)
POSITIVE_NUMERIC_GUARD_RE = re.compile(r"\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b\s*>\s*0\b")
POSITIVE_BOOL_GUARD_RE = re.compile(r"\brequire\s*\(\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\)", re.I)
LIVE_VALUE_CALL_RE = re.compile(
    r"\b(?:balanceOf|convertToAssets|previewRedeem|previewWithdraw|pricePerShare|"
    r"exchangeRate|totalAssets|assetBalance|underlyingBalance|marketValue)\s*\(",
    re.I,
)
ACCUMULATION_RE = re.compile(r"(?:\+=|=\s*[^;{}]*\+\s*[^;{}]*;|\breturn\s+[^;{}]*\+[^;{}]*;)", re.S)
EXTERNAL_CALL_RE = re.compile(
    r"(?:\b[A-Z][A-Za-z0-9_]*\s*\([^)]+\)|\b[A-Za-z_][A-Za-z0-9_]*)\s*\.\s*"
    r"[A-Za-z_][A-Za-z0-9_]*\s*\(",
    re.S,
)
VIEWISH_RE = re.compile(r"\b(?:view|pure)\b")
EXIT_OR_WITHDRAWAL_FUNCTION_RE = re.compile(r"(?:withdraw|withdrawal|exit|leave)", re.I)
EXIT_OR_WITHDRAWAL_METHOD_RE = re.compile(r"\.\s*(?:leave|exit|withdraw|redeem)\s*\(", re.I)


@dataclass(frozen=True)
class Block:
    name: str
    start: int
    body_start: int
    end: int
    header: str
    body: str


@dataclass(frozen=True)
class StorageRef:
    storage_id: str
    key: str
    text: str


@dataclass(frozen=True)
class GateWrite:
    storage_id: str
    key: str
    function: str
    line: int
    rhs: str
    direct_disable: bool
    parameter_disable: bool
    evidence: str


@dataclass(frozen=True)
class InflowGate:
    storage_id: str
    key: str
    function: str
    line: int
    evidence: str


@dataclass(frozen=True)
class PricingLoop:
    collection: str
    function: str
    line: int
    skip_gate_ids: frozenset[str]
    live_value_evidence: str
    evidence: str


@dataclass(frozen=True)
class MaintenanceLoop:
    collection: str
    function: str
    line: int
    evidence: str


@dataclass(frozen=True)
class ComponentCall:
    text: str
    method: str
    start: int
    end: int


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def compact(text: str, limit: int = 260) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def find_matching_pair(text: str, open_index: int, open_char: str, close_char: str) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == open_char:
            depth += 1
        elif char == close_char:
            depth -= 1
            if depth == 0:
                return index
    return -1


def extract_functions(code: str) -> list[Block]:
    blocks: list[Block] = []
    for match in FUNC_RE.finditer(code):
        open_paren = code.find("(", match.start())
        close_paren = find_matching_pair(code, open_paren, "(", ")")
        if close_paren == -1:
            continue
        brace = code.find("{", close_paren)
        semicolon = code.find(";", close_paren)
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue
        end = find_matching_pair(code, brace, "{", "}")
        if end == -1:
            continue
        blocks.append(
            Block(
                name=match.group("name"),
                start=match.start(),
                body_start=brace + 1,
                end=end,
                header=code[match.start() : brace],
                body=code[brace + 1 : end],
            )
        )
    return blocks


def visibility_of(block: Block) -> str:
    for visibility in ("external", "public", "internal", "private"):
        if re.search(rf"\b{visibility}\b", block.header):
            return visibility
    return "unknown"


def public_surface(block: Block) -> bool:
    return visibility_of(block) in {"external", "public"}


def is_viewish(block: Block) -> bool:
    return bool(VIEWISH_RE.search(block.header))


def extract_param_types(block: Block) -> dict[str, str]:
    open_paren = block.header.find("(")
    close_paren = find_matching_pair(block.header, open_paren, "(", ")") if open_paren != -1 else -1
    if close_paren == -1:
        return {}
    params: dict[str, str] = {}
    for raw in block.header[open_paren + 1 : close_paren].split(","):
        part = raw.strip()
        if not part:
            continue
        words = [word for word in IDENT_RE.findall(part) if word not in QUALIFIER_WORDS]
        if len(words) >= 2:
            params[words[-1]] = " ".join(words[:-1])
    return params


def extract_collections(code: str) -> set[str]:
    collections = {match.group("name") for match in COLLECTION_ARRAY_RE.finditer(code)}
    collections.update(match.group("name") for match in COLLECTION_SET_RE.finditer(code))
    return collections


def normalize_key(raw: str) -> str:
    return re.sub(r"\s+", "", raw)


def simple_identifier(raw: str) -> str | None:
    text = raw.strip()
    return text if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", text) else None


def parse_storage_ref(raw: str) -> StorageRef | None:
    match = STORAGE_ACCESS_RE.search(raw)
    if not match:
        return None
    base = match.group("base")
    field = match.group("field")
    storage_id = f"{base}.{field}" if field else base
    return StorageRef(storage_id=storage_id, key=normalize_key(match.group("key")), text=compact(match.group(0)))


def storage_refs(text: str) -> list[StorageRef]:
    refs: list[StorageRef] = []
    for match in STORAGE_ACCESS_RE.finditer(text):
        parsed = parse_storage_ref(match.group(0))
        if parsed:
            refs.append(parsed)
    return refs


def extract_conditions(text: str) -> list[tuple[str, int]]:
    conditions: list[tuple[str, int]] = []
    for match in REQUIRE_IF_RE.finditer(text):
        open_paren = text.find("(", match.start())
        close_paren = find_matching_pair(text, open_paren, "(", ")")
        if close_paren != -1:
            conditions.append((text[open_paren + 1 : close_paren], match.start()))
    return conditions


def parameter_can_disable(block: Block, param_name: str) -> bool:
    guarded_positive = False
    for condition, _ in extract_conditions(block.body):
        if POSITIVE_NUMERIC_GUARD_RE.search(condition):
            for match in POSITIVE_NUMERIC_GUARD_RE.finditer(condition):
                guarded_positive = guarded_positive or match.group("name") == param_name
        if POSITIVE_BOOL_GUARD_RE.search(f"require({condition})"):
            for match in POSITIVE_BOOL_GUARD_RE.finditer(f"require({condition})"):
                guarded_positive = guarded_positive or match.group("name") == param_name
    return not guarded_positive


def extract_gate_writes(blocks: list[Block], code: str) -> list[GateWrite]:
    writes: list[GateWrite] = []
    for block in blocks:
        if not public_surface(block) or is_viewish(block):
            continue
        params = extract_param_types(block)
        for match in ASSIGN_RE.finditer(block.body):
            ref = parse_storage_ref(match.group("ref"))
            if ref is None:
                continue
            rhs = compact(match.group("rhs"), 120)
            rhs_ident = simple_identifier(rhs)
            direct_disable = bool(DISABLING_LITERAL_RE.fullmatch(rhs))
            parameter_disable = bool(rhs_ident and rhs_ident in params and parameter_can_disable(block, rhs_ident))
            if not direct_disable and not parameter_disable:
                continue
            writes.append(
                GateWrite(
                    storage_id=ref.storage_id,
                    key=ref.key,
                    function=block.name,
                    line=line_for(code, block.body_start + match.start()),
                    rhs=rhs,
                    direct_disable=direct_disable,
                    parameter_disable=parameter_disable,
                    evidence=compact(match.group(0)),
                )
            )
        for match in DELETE_RE.finditer(block.body):
            ref = parse_storage_ref(match.group("ref"))
            if ref is None:
                continue
            writes.append(
                GateWrite(
                    storage_id=ref.storage_id,
                    key=ref.key,
                    function=block.name,
                    line=line_for(code, block.body_start + match.start()),
                    rhs="delete",
                    direct_disable=True,
                    parameter_disable=False,
                    evidence=compact(match.group(0)),
                )
            )
    return writes


def condition_blocks_inflow(condition: str) -> bool:
    if not storage_refs(condition):
        return False
    if re.search(r"(?:<=|>=|<|>|==|!=)", condition):
        return True
    if re.search(r"(?:!|\btrue\b|\bfalse\b)", condition, re.I):
        return True
    return True


def key_has_external_call(body: str, key: str) -> bool:
    if not key or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        return False
    patterns = [
        rf"\b[A-Z][A-Za-z0-9_]*\s*\(\s*{re.escape(key)}\s*\)\s*\.\s*[A-Za-z_][A-Za-z0-9_]*\s*\(",
        rf"\b{re.escape(key)}\s*\.\s*[A-Za-z_][A-Za-z0-9_]*\s*\(",
    ]
    return any(re.search(pattern, body, re.S) for pattern in patterns)


def extract_inflow_gates(blocks: list[Block], code: str) -> list[InflowGate]:
    gates: list[InflowGate] = []
    for block in blocks:
        if not public_surface(block) or is_viewish(block):
            continue
        for condition, offset in extract_conditions(block.body):
            if not condition_blocks_inflow(condition):
                continue
            for ref in storage_refs(condition):
                if key_has_external_call(block.body, simple_identifier(ref.key) or ""):
                    gates.append(
                        InflowGate(
                            storage_id=ref.storage_id,
                            key=ref.key,
                            function=block.name,
                            line=line_for(code, block.body_start + offset),
                            evidence=compact(condition),
                        )
                    )
    return gates


def extract_collection_relations(blocks: list[Block], collections: set[str]) -> dict[str, set[str]]:
    relations: dict[str, set[str]] = {name: set() for name in collections}
    for block in blocks:
        refs = storage_refs(block.body)
        for collection in collections:
            for match in re.finditer(rf"\b{re.escape(collection)}\s*\.\s*(?:push|add)\s*\(", block.body):
                open_paren = block.body.find("(", match.start())
                close_paren = find_matching_pair(block.body, open_paren, "(", ")")
                if close_paren == -1:
                    continue
                arg = simple_identifier(block.body[open_paren + 1 : close_paren])
                if not arg:
                    continue
                for ref in refs:
                    if simple_identifier(ref.key) == arg:
                        relations[collection].add(ref.storage_id)
    return relations


def extract_loops(body: str) -> list[tuple[int, str]]:
    loops: list[tuple[int, str]] = []
    for match in LOOP_RE.finditer(body):
        open_paren = body.find("(", match.start())
        close_paren = find_matching_pair(body, open_paren, "(", ")")
        if close_paren == -1:
            continue
        brace = body.find("{", close_paren)
        if brace == -1:
            continue
        end = find_matching_pair(body, brace, "{", "}")
        if end == -1:
            continue
        loops.append((match.start(), body[brace + 1 : end]))
    return loops


def collection_used_in_loop(loop_body: str, collection: str) -> bool:
    return bool(
        re.search(rf"\b{re.escape(collection)}\s*\[", loop_body)
        or re.search(rf"\b{re.escape(collection)}\s*\.\s*(?:at|get)\s*\(", loop_body)
    )


def component_aliases(loop_body: str, collection: str) -> set[str]:
    aliases: set[str] = set()
    index_expr = rf"{re.escape(collection)}\s*\[[^\]]+\]"
    at_expr = rf"{re.escape(collection)}\s*\.\s*(?:at|get)\s*\([^)]+\)"
    assignment = re.compile(
        rf"\b(?:address|I[A-Za-z_][A-Za-z0-9_]*|[A-Z][A-Za-z0-9_]*)\s+"
        rf"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:I[A-Za-z_][A-Za-z0-9_]*\s*\()?"
        rf"(?:{index_expr}|{at_expr})\s*\)?\s*;",
        re.S,
    )
    for match in assignment.finditer(loop_body):
        aliases.add(match.group("name"))
    return aliases


def component_ref_patterns(collection: str, aliases: set[str]) -> list[str]:
    patterns = [
        rf"{re.escape(collection)}\s*\[[^\]]+\]",
        rf"{re.escape(collection)}\s*\.\s*(?:at|get)\s*\([^)]+\)",
    ]
    patterns.extend(rf"\b{re.escape(alias)}\b" for alias in aliases)
    return patterns


def split_statements(text: str) -> list[tuple[int, str]]:
    statements: list[tuple[int, str]] = []
    start = 0
    paren_depth = 0
    bracket_depth = 0
    for index, char in enumerate(text):
        if char == "(":
            paren_depth += 1
        elif char == ")" and paren_depth:
            paren_depth -= 1
        elif char == "[":
            bracket_depth += 1
        elif char == "]" and bracket_depth:
            bracket_depth -= 1
        elif char == ";" and paren_depth == 0 and bracket_depth == 0:
            statements.append((start, text[start : index + 1]))
            start = index + 1
    tail = text[start:]
    if tail.strip():
        statements.append((start, tail))
    return statements


def component_external_calls(text: str, ref_patterns: list[str]) -> list[ComponentCall]:
    calls: list[ComponentCall] = []
    seen: set[tuple[int, int]] = set()
    for ref_pattern in ref_patterns:
        target_call_re = re.compile(
            rf"(?:\b[A-Za-z_][A-Za-z0-9_]*\s*\(\s*{ref_pattern}\s*\)|{ref_pattern})"
            rf"\s*\.\s*(?P<method>[A-Za-z_][A-Za-z0-9_]*)\s*\(",
            re.S,
        )
        for match in target_call_re.finditer(text):
            open_paren = match.end() - 1
            close_paren = find_matching_pair(text, open_paren, "(", ")")
            if close_paren == -1:
                continue
            span = (match.start(), close_paren + 1)
            if span in seen:
                continue
            seen.add(span)
            calls.append(
                ComponentCall(
                    text=compact(text[match.start() : close_paren + 1]),
                    method=match.group("method"),
                    start=match.start(),
                    end=close_paren + 1,
                )
            )
    return sorted(calls, key=lambda call: call.start)


def preferred_component_call_evidence(text: str, ref_patterns: list[str]) -> str | None:
    calls = component_external_calls(text, ref_patterns)
    if not calls:
        return None
    known_live_value = [call for call in calls if LIVE_VALUE_CALL_RE.search(f"{call.method}(")]
    return (known_live_value or calls)[0].text


def expression_value_evidence(
    expression: str,
    ref_patterns: list[str],
    tainted_vars: dict[str, str],
) -> str | None:
    direct_evidence = preferred_component_call_evidence(expression, ref_patterns)
    if direct_evidence:
        return direct_evidence
    for name, evidence in tainted_vars.items():
        if re.search(rf"\b{re.escape(name)}\b", expression):
            return evidence
    return None


PLUS_ASSIGN_RE = re.compile(r"\b(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*\+=\s*(?P<rhs>.+?)\s*;?\s*$", re.S)
PLAIN_ASSIGN_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_\]\.\)])(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*(?<![=!<>])=(?!=)\s*(?P<rhs>.+?)\s*;?\s*$",
    re.S,
)
RETURN_RE = re.compile(r"\breturn\s+(?P<rhs>.+?)\s*;?\s*$", re.S)


def is_accumulating_assignment(lhs: str, rhs: str) -> bool:
    return "+" in rhs and bool(re.search(rf"\b{re.escape(lhs)}\b", rhs))


def live_value_evidence(loop_body: str, collection: str) -> str | None:
    if not ACCUMULATION_RE.search(loop_body):
        return None
    aliases = component_aliases(loop_body, collection)
    refs = component_ref_patterns(collection, aliases)
    tainted_vars: dict[str, str] = {}
    for _, statement in split_statements(loop_body):
        plus_assign = PLUS_ASSIGN_RE.search(statement)
        if plus_assign:
            evidence = expression_value_evidence(plus_assign.group("rhs"), refs, tainted_vars)
            if evidence:
                return evidence
            continue

        plain_assign = PLAIN_ASSIGN_RE.search(statement)
        if plain_assign:
            lhs = plain_assign.group("lhs")
            rhs = plain_assign.group("rhs")
            evidence = expression_value_evidence(rhs, refs, tainted_vars)
            if evidence and is_accumulating_assignment(lhs, rhs):
                return evidence
            if evidence:
                tainted_vars[lhs] = evidence
            else:
                tainted_vars.pop(lhs, None)
            continue

        returned = RETURN_RE.search(statement)
        if returned and "+" in returned.group("rhs"):
            evidence = expression_value_evidence(returned.group("rhs"), refs, tainted_vars)
            if evidence:
                return evidence
    return None


def skip_gate_ids(loop_body: str) -> set[str]:
    ids: set[str] = set()
    for condition, offset in extract_conditions(loop_body):
        tail = loop_body[offset : offset + 400]
        if "continue" not in tail:
            continue
        for ref in storage_refs(condition):
            ids.add(ref.storage_id)
    return ids


def extract_pricing_loops(blocks: list[Block], collections: set[str], code: str) -> list[PricingLoop]:
    loops: list[PricingLoop] = []
    for block in blocks:
        for offset, loop_body in extract_loops(block.body):
            for collection in collections:
                if not collection_used_in_loop(loop_body, collection):
                    continue
                evidence = live_value_evidence(loop_body, collection)
                if evidence is None:
                    continue
                if exit_or_withdrawal_loop(block, evidence):
                    continue
                loops.append(
                    PricingLoop(
                        collection=collection,
                        function=block.name,
                        line=line_for(code, block.body_start + offset),
                        skip_gate_ids=frozenset(skip_gate_ids(loop_body)),
                        live_value_evidence=evidence,
                        evidence=compact(loop_body),
                    )
                )
    return loops


def is_valuation_like(loop_body: str, collection: str) -> bool:
    return live_value_evidence(loop_body, collection) is not None


def exit_or_withdrawal_loop(block: Block, evidence: str) -> bool:
    if is_viewish(block):
        return False
    return bool(EXIT_OR_WITHDRAWAL_FUNCTION_RE.search(block.name) or EXIT_OR_WITHDRAWAL_METHOD_RE.search(evidence))


def extract_maintenance_loops(blocks: list[Block], collections: set[str], code: str) -> list[MaintenanceLoop]:
    loops: list[MaintenanceLoop] = []
    for block in blocks:
        if is_viewish(block):
            continue
        for offset, loop_body in extract_loops(block.body):
            if not EXTERNAL_CALL_RE.search(loop_body):
                continue
            for collection in collections:
                if not collection_used_in_loop(loop_body, collection):
                    continue
                if is_valuation_like(loop_body, collection):
                    continue
                loops.append(
                    MaintenanceLoop(
                        collection=collection,
                        function=block.name,
                        line=line_for(code, block.body_start + offset),
                        evidence=compact(loop_body),
                    )
                )
    return loops


def function_removes_from_collection(block: Block, collection: str, key: str) -> bool:
    if re.search(rf"\b{re.escape(collection)}\s*\.\s*(?:remove|pop)\s*\(", block.body):
        return True
    if re.search(rf"\bdelete\s+{re.escape(collection)}\s*\[", block.body):
        return True
    if re.search(rf"\b{re.escape(collection)}\s*\[[^\]]+\]\s*=\s*{re.escape(collection)}\s*\[[^\]]+\]\s*;", block.body):
        return bool(re.search(rf"\b{re.escape(collection)}\s*\.\s*pop\s*\(", block.body))
    if key and re.search(rf"\b{re.escape(collection)}\s*\.\s*remove\s*\(\s*{re.escape(key)}\s*\)", block.body):
        return True
    return False


def maintenance_suppresses(write: GateWrite, maint: list[MaintenanceLoop], collection: str) -> bool:
    if write.direct_disable:
        return False
    if not write.parameter_disable:
        return False
    return any(item.collection == collection for item in maint)


def make_finding(
    path: Path,
    code: str,
    loop: PricingLoop,
    write: GateWrite,
    inflow: InflowGate,
    relation_reason: str,
) -> dict[str, Any]:
    return {
        "vuln_class": VULN_CLASS,
        "file": str(path),
        "line": min(loop.line, write.line, inflow.line),
        "collection": loop.collection,
        "pricing_function": loop.function,
        "gate_function": write.function,
        "inflow_function": inflow.function,
        "gate_storage": write.storage_id,
        "missing_guard": (
            "The valuation still includes a component after its inflow gate has been disabled"
        ),
        "severity": "HIGH",
        "exploit_sketch": (
            f"{write.function} can disable inflow gate {write.storage_id}, and {inflow.function} uses that gate before "
            f"calling the component, but {loop.function} still sums live externally observable value from the same dynamic "
            f"collection without skipping the disabled predicate. A direct donation into the stranded component can inflate NAV "
            f"and shift redeemable value to the attacker."
        ),
        "evidence": {
            "relation": relation_reason,
            "disable_write": write.evidence,
            "inflow_gate": inflow.evidence,
            "valuation_read": loop.live_value_evidence,
            "valuation_loop": loop.evidence,
        },
    }


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8", errors="ignore")
    code = strip_comments_and_strings(raw)
    blocks = extract_functions(code)
    block_by_name = {block.name: block for block in blocks}
    collections = extract_collections(code)
    writes = extract_gate_writes(blocks, code)
    inflows = extract_inflow_gates(blocks, code)
    pricing = extract_pricing_loops(blocks, collections, code)
    maint = extract_maintenance_loops(blocks, collections, code)
    relations = extract_collection_relations(blocks, collections)

    inflows_by_storage: dict[str, list[InflowGate]] = {}
    for inflow in inflows:
        inflows_by_storage.setdefault(inflow.storage_id, []).append(inflow)

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for loop in pricing:
        related_ids = relations.get(loop.collection, set())
        for write in writes:
            if related_ids and write.storage_id not in related_ids:
                continue
            if write.storage_id in loop.skip_gate_ids:
                continue
            inflow_candidates = inflows_by_storage.get(write.storage_id, [])
            if not inflow_candidates:
                continue
            write_block = block_by_name.get(write.function)
            if write_block is not None and function_removes_from_collection(write_block, loop.collection, simple_identifier(write.key) or ""):
                continue
            if maintenance_suppresses(write, maint, loop.collection):
                continue
            key = (str(path), loop.function, write.storage_id)
            if key in seen:
                continue
            seen.add(key)
            relation_reason = "add-path links gate storage to pricing collection" if related_ids else "same-file gate and pricing collection"
            findings.append(make_finding(path, code, loop, write, inflow_candidates[0], relation_reason))
    return findings


def iter_solidity_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            for candidate in sorted(path.rglob("*.sol")):
                if any(part in EXCLUDED_DIRS for part in candidate.parts):
                    continue
                files.append(candidate)
        elif path.is_file() and path.suffix == ".sol":
            files.append(path)
    return files


def build_output(paths: list[str]) -> dict[str, Any]:
    files = iter_solidity_files(paths)
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in files:
        try:
            findings.extend(scan_file(path))
        except OSError as exc:
            errors.append({"file": str(path), "error": str(exc)})
    findings.sort(key=lambda item: (item.get("file", ""), item.get("line", 0), item.get("collection", "")))
    if not files:
        errors.append({"file": str(Path(paths[0]).resolve()), "error": "no Solidity files found"})
    status = "error" if errors else ("review-needed" if findings else "pass")
    return {
        "schema": SCHEMA,
        "detector": DETECTOR,
        "status": status,
        "findings": findings,
        "errors": errors,
        "summary": {
            "files_scanned": len(files),
            "finding_count": len(findings),
            "high_or_critical_count": sum(1 for item in findings if item.get("severity") in {"HIGH", "CRITICAL"}),
        },
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Detect NAV-inclusive decommissioned Solidity components.")
    parser.add_argument("paths", nargs="+", help="Solidity file(s) or repo directories to scan")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    output = build_output(args.paths)
    print(json.dumps(output, indent=2, sort_keys=True))
    if output["summary"]["high_or_critical_count"]:
        return 2
    if output["errors"]:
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
    raise SystemExit(main(sys.argv[1:]))
