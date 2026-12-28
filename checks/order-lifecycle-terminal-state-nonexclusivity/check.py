#!/usr/bin/env python3
"""Read-only Solidity detector for terminal payout state nonexclusivity."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


DETECTOR_ID = "order-lifecycle-terminal-state-nonexclusivity"
VULN_CLASS = "order-lifecycle-terminal-state-nonexclusivity"
FAIL_SEVERITIES = {"HIGH", "CRITICAL"}

IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
STRUCT_RE = re.compile(r"\bstruct\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{")
FUNCTION_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(")
REQUIRE_RE = re.compile(r"\b(?:require|assert)\s*\(")
CALL_RE = re.compile(
    r"\.\s*(?P<method>call|transfer|send|safeTransfer|safeTransferFrom|transferFrom)\s*"
    r"(?:\{[^{};]*\})?\s*\(",
    re.S,
)
ASSIGNMENT_RE = re.compile(
    r"(?:(?:[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]*\])?|uint\d*|int\d*|address|bool|bytes\d*|string)"
    r"(?:\s+(?:memory|calldata|storage|payable))*\s+)?"
    r"(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<rhs>[^;{}]+);",
    re.S,
)

VISIBILITY_WORDS = {
    "public",
    "private",
    "internal",
    "external",
    "constant",
    "immutable",
    "override",
}
PARAM_NOISE = {
    "memory",
    "calldata",
    "storage",
    "payable",
    "indexed",
    "address",
    "uint",
    "uint256",
    "uint128",
    "uint64",
    "uint32",
    "uint16",
    "uint8",
    "int",
    "int256",
    "bool",
    "bytes",
    "bytes32",
    "string",
}
LIFECYCLE_FIELD_RE = re.compile(
    r"^(?:status|state|phase|active|settled|cancelled|canceled|claimed|consumed|"
    r"finalized|fulfilled|completed|withdrawn|refunded|closed|sold|listed|ended)$",
    re.I,
)
CLAIMABLE_FIELD_RE = re.compile(
    r"(?:amount|escrow|price|bid|value|deposit|refund|proceeds|payment|payout|"
    r"balance|stake|collateral|funds|highestBid|reserve|claim)",
    re.I,
)
TERMINAL_WORD_RE = re.compile(
    r"(?:Settled|Settlement|Fulfilled|Completed|Complete|Cancelled|Canceled|Refunded|"
    r"Withdrawn|Claimed|Consumed|Closed|Ended|Inactive|Delisted|Sold)",
    re.I,
)
ACTIVE_WORD_RE = re.compile(r"(?:Active|Open|Live|Listed|Created|Pending)", re.I)
SETTLE_NAME_RE = re.compile(r"^(?:complete|settle|fulfill|buyNow|buy|accept|execute)", re.I)
CANCEL_NAME_RE = re.compile(r"(?:delist|cancel|withdraw|refund|reclaim|return)", re.I)
CLAIM_LATCH_NAME_RE = re.compile(
    r"(?:claimed|claim|consumed|withdrawn|refunded|redeemed|paid|processed)",
    re.I,
)
EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    "out",
    "cache",
    "artifacts",
    "broadcast",
    "coverage",
}


class DetectionError(Exception):
    """User-facing detector error."""


@dataclass(frozen=True)
class StructDef:
    name: str
    fields: set[str]


@dataclass(frozen=True)
class MappingDef:
    name: str
    key_type: str
    value_type: str
    fields: set[str]


@dataclass(frozen=True)
class FunctionBlock:
    name: str
    params: set[str]
    header: str
    body: str
    file: str
    line: int


@dataclass
class RecordUse:
    mapping_def: MappingDef
    aliases: dict[str, str] = field(default_factory=dict)
    direct_ids: set[str] = field(default_factory=set)
    derived_vars: dict[str, int] = field(default_factory=dict)
    derived_fields: set[str] = field(default_factory=set)


@dataclass
class TerminalPath:
    file: str
    line: int
    function: str
    mapping_name: str
    record_type: str
    role: str
    payout_methods: set[str]
    payout_fields: set[str]
    first_payout_offset: int
    active_guards: list[str]
    terminal_writes: list[str]
    delete_writes: list[str]

    @property
    def has_active_guard(self) -> bool:
        return bool(self.active_guards)

    @property
    def has_terminal_write(self) -> bool:
        return bool(self.terminal_writes or self.delete_writes)

    @property
    def is_latched(self) -> bool:
        return self.has_active_guard and self.has_terminal_write


def blank_preserving_newlines(text: str) -> str:
    return "".join("\n" if char == "\n" else " " for char in text)


def strip_comments_and_strings(source: str) -> str:
    out: list[str] = []
    i = 0
    state = "code"
    quote = ""
    while i < len(source):
        char = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if state == "code":
            if char == "/" and nxt == "/":
                out.extend("  ")
                i += 2
                state = "line_comment"
            elif char == "/" and nxt == "*":
                out.extend("  ")
                i += 2
                state = "block_comment"
            elif char in {"'", '"'}:
                quote = char
                out.append(" ")
                i += 1
                state = "string"
            else:
                out.append(char)
                i += 1
        elif state == "line_comment":
            if char == "\n":
                out.append("\n")
                state = "code"
            else:
                out.append(" ")
            i += 1
        elif state == "block_comment":
            if char == "*" and nxt == "/":
                out.extend("  ")
                i += 2
                state = "code"
            else:
                out.append("\n" if char == "\n" else " ")
                i += 1
        else:
            if char == "\\" and i + 1 < len(source):
                out.extend("  ")
                i += 2
            elif char == quote:
                out.append(" ")
                i += 1
                state = "code"
            else:
                out.append("\n" if char == "\n" else " ")
                i += 1
    return "".join(out)


def find_matching(text: str, open_index: int, opener: str, closer: str) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        if text[index] == opener:
            depth += 1
        elif text[index] == closer:
            depth -= 1
            if depth == 0:
                return index
    return -1


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def compact(text: str, limit: int = 220) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def split_top_level_arrow(inner: str) -> tuple[str, str] | None:
    depth = 0
    for index in range(len(inner) - 1):
        char = inner[index]
        if char == "(":
            depth += 1
        elif char == ")" and depth > 0:
            depth -= 1
        elif char == "=" and inner[index + 1] == ">" and depth == 0:
            return inner[:index].strip(), inner[index + 2 :].strip()
    return None


def parse_structs(code: str) -> dict[str, StructDef]:
    structs: dict[str, StructDef] = {}
    pos = 0
    while True:
        match = STRUCT_RE.search(code, pos)
        if not match:
            break
        open_brace = code.find("{", match.end() - 1)
        close_brace = find_matching(code, open_brace, "{", "}")
        if close_brace == -1:
            pos = match.end()
            continue
        body = code[open_brace + 1 : close_brace]
        fields: set[str] = set()
        for statement in body.split(";"):
            tokens = IDENT_RE.findall(statement)
            if tokens:
                fields.add(tokens[-1])
        structs[match.group("name")] = StructDef(match.group("name"), fields)
        pos = close_brace + 1
    return structs


def struct_is_record(struct_def: StructDef) -> bool:
    return any(LIFECYCLE_FIELD_RE.search(field) for field in struct_def.fields) or any(
        CLAIMABLE_FIELD_RE.search(field) for field in struct_def.fields
    )


def parse_mappings(code: str, structs: dict[str, StructDef]) -> dict[str, MappingDef]:
    mappings: dict[str, MappingDef] = {}
    for match in re.finditer(r"\bmapping\s*\(", code):
        open_paren = code.find("(", match.end() - 1)
        close_paren = find_matching(code, open_paren, "(", ")")
        if close_paren == -1:
            continue
        semicolon = code.find(";", close_paren)
        if semicolon == -1:
            continue
        split = split_top_level_arrow(code[open_paren + 1 : close_paren])
        if not split:
            continue
        key_type, value_expr = split
        tail = code[close_paren + 1 : semicolon]
        tail_tokens = [tok for tok in IDENT_RE.findall(tail) if tok not in VISIBILITY_WORDS]
        value_tokens = IDENT_RE.findall(value_expr)
        if not tail_tokens or not value_tokens:
            continue
        name = tail_tokens[-1]
        value_type = value_tokens[-1]
        struct_def = structs.get(value_type)
        if not struct_def or not struct_is_record(struct_def):
            continue
        mappings[name] = MappingDef(
            name=name,
            key_type=compact(key_type, 80),
            value_type=value_type,
            fields=struct_def.fields,
        )
    return mappings


def parse_params(param_text: str) -> set[str]:
    params: set[str] = set()
    current = []
    depth = 0
    parts: list[str] = []
    for char in param_text:
        if char in "([{":
            depth += 1
        elif char in ")]}" and depth > 0:
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    if current:
        parts.append("".join(current))
    for part in parts:
        tokens = [token for token in IDENT_RE.findall(part) if token not in PARAM_NOISE]
        if len(tokens) >= 2:
            params.add(tokens[-1])
        elif tokens:
            params.add(tokens[-1])
    return params


def parse_functions(source: str, code: str, path: Path) -> list[FunctionBlock]:
    functions: list[FunctionBlock] = []
    pos = 0
    while True:
        match = FUNCTION_RE.search(code, pos)
        if not match:
            break
        open_paren = code.find("(", match.end() - 1)
        close_paren = find_matching(code, open_paren, "(", ")")
        if close_paren == -1:
            pos = match.end()
            continue
        brace = code.find("{", close_paren)
        semicolon = code.find(";", close_paren)
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            pos = close_paren + 1
            continue
        close_brace = find_matching(code, brace, "{", "}")
        if close_brace == -1:
            pos = brace + 1
            continue
        functions.append(
            FunctionBlock(
                name=match.group("name"),
                params=parse_params(code[open_paren + 1 : close_paren]),
                header=code[match.start() : brace],
                body=code[brace + 1 : close_brace],
                file=str(path),
                line=line_for(source, match.start()),
            )
        )
        pos = close_brace + 1
    return functions


def word_re(name: str) -> str:
    return rf"\b{re.escape(name)}\b"


def record_field_patterns(record: RecordUse) -> list[re.Pattern[str]]:
    patterns: list[re.Pattern[str]] = []
    for alias in record.aliases:
        patterns.append(re.compile(rf"{word_re(alias)}\s*\.\s*(?P<field>[A-Za-z_][A-Za-z0-9_]*)"))
    mapping = re.escape(record.mapping_def.name)
    patterns.append(re.compile(rf"\b{mapping}\s*\[[^\]]+\]\s*\.\s*(?P<field>[A-Za-z_][A-Za-z0-9_]*)"))
    return patterns


def fields_referenced(text: str, record: RecordUse) -> set[str]:
    fields: set[str] = set()
    known = record.mapping_def.fields
    for pattern in record_field_patterns(record):
        for match in pattern.finditer(text):
            field_name = match.group("field")
            if field_name in known:
                fields.add(field_name)
    return fields


def extract_record_uses(function: FunctionBlock, mappings: dict[str, MappingDef]) -> dict[str, RecordUse]:
    uses: dict[str, RecordUse] = {}
    body = function.body
    for mapping_def in mappings.values():
        mapping_re = re.escape(mapping_def.name)
        direct_ids = {
            compact(match.group("id"), 80)
            for match in re.finditer(rf"\b{mapping_re}\s*\[(?P<id>[^\]]+)\]", body)
        }
        aliases: dict[str, str] = {}
        alias_re = re.compile(
            rf"\b{re.escape(mapping_def.value_type)}\s+"
            rf"(?:storage|memory|calldata)?\s*"
            rf"(?P<alias>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
            rf"{mapping_re}\s*\[(?P<id>[^\]]+)\]\s*;",
            re.S,
        )
        for match in alias_re.finditer(body):
            aliases[match.group("alias")] = compact(match.group("id"), 80)
        if not direct_ids and not aliases:
            continue
        record = RecordUse(mapping_def=mapping_def, aliases=aliases, direct_ids=direct_ids)
        for assign in ASSIGNMENT_RE.finditer(body):
            lhs = assign.group("lhs")
            rhs = assign.group("rhs")
            refs = fields_referenced(rhs, record)
            if refs:
                record.derived_vars.setdefault(lhs, assign.start())
                record.derived_fields.update(refs)
        uses[mapping_def.name] = record
    return uses


def extract_balanced_calls(body: str, start_re: re.Pattern[str]) -> Iterable[tuple[int, int, str, str]]:
    for match in start_re.finditer(body):
        open_paren = match.end() - 1
        close_paren = find_matching(body, open_paren, "(", ")")
        if close_paren == -1:
            continue
        semicolon = body.find(";", close_paren)
        end = semicolon + 1 if semicolon != -1 else close_paren + 1
        start = max(body.rfind(";", 0, match.start()) + 1, body.rfind("\n", 0, match.start()) + 1)
        yield match.start(), end, match.group("method"), body[start:end]


def call_ties_to_record(call_text: str, call_offset: int, record: RecordUse) -> tuple[bool, set[str]]:
    fields = fields_referenced(call_text, record)
    for var_name, var_offset in record.derived_vars.items():
        if var_offset <= call_offset and re.search(word_re(var_name), call_text):
            fields.update(record.derived_fields)
    return bool(fields), fields


def require_args(prefix: str) -> list[str]:
    args: list[str] = []
    for match in REQUIRE_RE.finditer(prefix):
        open_paren = match.end() - 1
        close_paren = find_matching(prefix, open_paren, "(", ")")
        if close_paren != -1:
            args.append(prefix[open_paren + 1 : close_paren])
    return args


def expression_has_claim_guard(expr: str) -> bool:
    for match in re.finditer(r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]+\])+", expr):
        name = match.group("name")
        if not CLAIM_LATCH_NAME_RE.search(name):
            continue
        before = expr[: match.start()]
        after = expr[match.end() :]
        if re.search(r"!\s*$", before):
            return True
        if re.match(r"\s*==\s*false\b", after, re.I):
            return True
        if re.search(r"false\s*==\s*$", before, re.I):
            return True
    return False


def expression_has_record_active_guard(expr: str, record: RecordUse) -> bool:
    if expression_has_claim_guard(expr):
        return True
    field_refs = fields_referenced(expr, record)
    if not field_refs:
        return False
    for field_name in field_refs:
        field = re.escape(field_name)
        record_ref = (
            rf"(?:"
            + "|".join(
                [rf"{word_re(alias)}\s*\.\s*{field}" for alias in record.aliases]
                + [rf"\b{re.escape(record.mapping_def.name)}\s*\[[^\]]+\]\s*\.\s*{field}"]
            )
            + rf")"
        )
        if field_name.lower() in {"status", "state", "phase"}:
            if re.search(record_ref + rf"\s*==\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?{ACTIVE_WORD_RE.pattern}", expr, re.I):
                return True
            if re.search(record_ref + rf"\s*!=\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?{TERMINAL_WORD_RE.pattern}", expr, re.I):
                return True
        if field_name.lower() == "active":
            if re.search(record_ref + r"(?:\s*==\s*true\b)?", expr, re.I):
                return True
            if re.search(r"true\s*==\s*" + record_ref, expr, re.I):
                return True
        if field_name.lower() in {
            "settled",
            "cancelled",
            "canceled",
            "claimed",
            "consumed",
            "finalized",
            "fulfilled",
            "completed",
            "withdrawn",
            "refunded",
            "closed",
        }:
            if re.search(r"!\s*" + record_ref, expr, re.I):
                return True
            if re.search(record_ref + r"\s*==\s*false\b", expr, re.I):
                return True
            if re.search(r"false\s*==\s*" + record_ref, expr, re.I):
                return True
    return False


def expression_has_zero_struct_guard(expr: str, record: RecordUse) -> bool:
    field_refs = fields_referenced(expr, record)
    if not field_refs:
        return False
    for field_name in field_refs:
        field = re.escape(field_name)
        record_ref = (
            rf"(?:"
            + "|".join(
                [rf"{word_re(alias)}\s*\.\s*{field}" for alias in record.aliases]
                + [rf"\b{re.escape(record.mapping_def.name)}\s*\[[^\]]+\]\s*\.\s*{field}"]
            )
            + rf")"
        )
        if re.search(record_ref + r"\s*!=\s*address\s*\(\s*0\s*\)", expr, re.I):
            return True
        if re.search(record_ref + r"\s*(?:>|!=)\s*0\b", expr, re.I):
            return True
    return False


def terminal_assignment_to_record(lhs: str, rhs: str, record: RecordUse) -> str | None:
    lhs = compact(lhs, 120)
    rhs = compact(rhs, 120)
    for field_name in record.mapping_def.fields:
        field = re.escape(field_name)
        refs = [rf"{word_re(alias)}\s*\.\s*{field}" for alias in record.aliases]
        refs.append(rf"\b{re.escape(record.mapping_def.name)}\s*\[[^\]]+\]\s*\.\s*{field}")
        if not any(re.fullmatch(pattern, lhs, re.I) for pattern in refs):
            continue
        lower = field_name.lower()
        if lower in {"status", "state", "phase"} and TERMINAL_WORD_RE.search(rhs) and not ACTIVE_WORD_RE.fullmatch(rhs):
            return f"{lhs} = {rhs}"
        if lower == "active" and re.fullmatch(r"false", rhs, re.I):
            return f"{lhs} = false"
        if lower in {
            "settled",
            "cancelled",
            "canceled",
            "claimed",
            "consumed",
            "finalized",
            "fulfilled",
            "completed",
            "withdrawn",
            "refunded",
            "closed",
        } and re.fullmatch(r"true", rhs, re.I):
            return f"{lhs} = true"
    return None


def assignment_lhs_spans(body: str, assign: re.Match[str]) -> tuple[str, str]:
    statement_start = max(body.rfind(";", 0, assign.start()) + 1, body.rfind("\n", 0, assign.start()) + 1)
    statement = body[statement_start : assign.end()]
    before_eq = statement.split("=", 1)[0]
    tokens = IDENT_RE.findall(before_eq)
    if not tokens:
        return assign.group("lhs"), assign.group("rhs")
    lhs_name = tokens[-1]
    lhs_match = re.search(rf"([A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]+\])*(?:\s*\.\s*)?{re.escape(lhs_name)}|{re.escape(lhs_name)})\s*$", before_eq)
    lhs = lhs_match.group(1) if lhs_match else assign.group("lhs")
    return compact(lhs, 160), assign.group("rhs")


def terminal_latch_writes(prefix: str, record: RecordUse) -> tuple[list[str], list[str]]:
    writes: list[str] = []
    deletes: list[str] = []
    mapping = re.escape(record.mapping_def.name)
    for match in re.finditer(rf"\bdelete\s+{mapping}\s*\[[^\]]+\]\s*;", prefix):
        deletes.append(compact(match.group(0), 160))
    for match in re.finditer(
        r"(?P<lhs>\b[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]+\])+)\s*=\s*(?P<rhs>true|false)\s*;",
        prefix,
        re.I,
    ):
        lhs = compact(match.group("lhs"), 140)
        rhs = match.group("rhs")
        if CLAIM_LATCH_NAME_RE.search(lhs) and re.fullmatch(r"true", rhs, re.I):
            writes.append(f"{lhs} = true")
    for assign in ASSIGNMENT_RE.finditer(prefix):
        lhs, rhs = assignment_lhs_spans(prefix, assign)
        terminal = terminal_assignment_to_record(lhs, rhs, record)
        if terminal:
            writes.append(terminal)
            continue
        if CLAIM_LATCH_NAME_RE.search(lhs) and re.search(r"\[[^\]]+\]", lhs) and re.fullmatch(r"\s*true\s*", rhs, re.I):
            writes.append(f"{compact(lhs, 120)} = true")
    return writes, deletes


def active_guards(prefix: str, record: RecordUse) -> list[str]:
    guards: list[str] = []
    for expr in require_args(prefix):
        if expression_has_record_active_guard(expr, record):
            guards.append(compact(expr, 180))
    return guards


def zero_struct_guards(prefix: str, record: RecordUse) -> list[str]:
    guards: list[str] = []
    for expr in require_args(prefix):
        if expression_has_zero_struct_guard(expr, record):
            guards.append(compact(expr, 180))
    return guards


def function_role(name: str) -> str:
    if CANCEL_NAME_RE.search(name):
        return "cancel_or_refund"
    if SETTLE_NAME_RE.search(name):
        return "settle_or_fulfill"
    if re.search(r"claim", name, re.I):
        return "claim"
    return "terminal_payout"


def terminal_paths_for_function(function: FunctionBlock, mappings: dict[str, MappingDef]) -> list[TerminalPath]:
    paths: list[TerminalPath] = []
    record_uses = extract_record_uses(function, mappings)
    if not record_uses:
        return paths
    calls = list(extract_balanced_calls(function.body, CALL_RE))
    if not calls:
        return paths
    for record in record_uses.values():
        methods: set[str] = set()
        fields: set[str] = set()
        first_offset: int | None = None
        for call_offset, _end, method, call_text in calls:
            tied, tied_fields = call_ties_to_record(call_text, call_offset, record)
            if not tied:
                continue
            methods.add(method)
            fields.update(tied_fields)
            if first_offset is None or call_offset < first_offset:
                first_offset = call_offset
        if first_offset is None:
            continue
        prefix = function.body[:first_offset]
        guards = active_guards(prefix, record)
        writes, deletes = terminal_latch_writes(prefix, record)
        if deletes:
            guards.extend(zero_struct_guards(prefix, record))
        paths.append(
            TerminalPath(
                file=function.file,
                line=function.line,
                function=function.name,
                mapping_name=record.mapping_def.name,
                record_type=record.mapping_def.value_type,
                role=function_role(function.name),
                payout_methods=methods,
                payout_fields=fields,
                first_payout_offset=first_offset,
                active_guards=guards,
                terminal_writes=writes,
                delete_writes=deletes,
            )
        )
    return paths


def missing_latch_reason(a: TerminalPath, b: TerminalPath) -> str:
    missing: list[str] = []
    for label, path in (("path_a", a), ("path_b", b)):
        lacks: list[str] = []
        if not path.has_active_guard:
            lacks.append("active/unclaimed guard")
        if not path.has_terminal_write:
            lacks.append("terminal write/delete before payout")
        if lacks:
            missing.append(f"{label} missing " + " and ".join(lacks))
    if not missing:
        return "paired terminal paths do not share a provable lifecycle latch"
    return "; ".join(missing)


def pair_is_interesting(a: TerminalPath, b: TerminalPath) -> bool:
    if a.function == b.function:
        return False
    if a.is_latched and b.is_latched:
        return False
    if a.payout_fields.intersection(b.payout_fields):
        return True
    if {a.role, b.role} == {"settle_or_fulfill", "cancel_or_refund"}:
        return True
    if a.mapping_name == b.mapping_name and (a.role != b.role or a.role != "terminal_payout"):
        return True
    return False


def finding_for_pair(a: TerminalPath, b: TerminalPath) -> dict[str, Any]:
    overlap = sorted(a.payout_fields.intersection(b.payout_fields))
    return {
        "type": "finding",
        "detector_id": DETECTOR_ID,
        "vuln_class": VULN_CLASS,
        "severity": "HIGH",
        "record_type": a.record_type,
        "record_mapping": a.mapping_name,
        "path_a": a.function,
        "path_b": b.function,
        "missing_latch": missing_latch_reason(a, b),
        "reason": "distinct terminal payout paths can release record-tied escrow without both paths consuming a shared lifecycle latch before payout",
        "localized_step": f"{Path(a.file).name}:{a.line} {a.function} vs {Path(b.file).name}:{b.line} {b.function}",
        "rollback_point": "last version with mutually exclusive order lifecycle transitions",
        "evidence": {
            "path_a": {
                "file": a.file,
                "line": a.line,
                "role": a.role,
                "payout_methods": sorted(a.payout_methods),
                "payout_fields": sorted(a.payout_fields),
                "active_guards": a.active_guards,
                "terminal_writes": a.terminal_writes,
                "delete_writes": a.delete_writes,
            },
            "path_b": {
                "file": b.file,
                "line": b.line,
                "role": b.role,
                "payout_methods": sorted(b.payout_methods),
                "payout_fields": sorted(b.payout_fields),
                "active_guards": b.active_guards,
                "terminal_writes": b.terminal_writes,
                "delete_writes": b.delete_writes,
            },
            "shared_payout_fields": overlap,
        },
        "proposed_retry": "Manually trace both terminal paths for the same record id and confirm checks-effects lifecycle consumption before external payout.",
        "proposed_rollback": "Disable one terminal path or restore the previous shared status/delete latch until the FSM transition is repaired.",
        "proposed_fix_diff": None,
        "review_required": True,
    }


def analyze_source(path: Path) -> list[dict[str, Any]]:
    source = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(source)
    structs = parse_structs(code)
    mappings = parse_mappings(code, structs)
    if not mappings:
        return []
    all_paths: list[TerminalPath] = []
    for function in parse_functions(source, code, path):
        all_paths.extend(terminal_paths_for_function(function, mappings))
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for index, left in enumerate(all_paths):
        for right in all_paths[index + 1 :]:
            if left.mapping_name != right.mapping_name:
                continue
            if not pair_is_interesting(left, right):
                continue
            key = (left.mapping_name, left.function, right.function)
            if key in seen:
                continue
            seen.add(key)
            first, second = sorted([left, right], key=lambda item: (item.file, item.line, item.function))
            findings.append(finding_for_pair(first, second))
    return findings


def collect_solidity_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if not path.exists():
            raise DetectionError(f"input path does not exist: {raw}")
        if path.is_file():
            if path.suffix == ".sol":
                files.append(path)
            continue
        if path.is_dir():
            for candidate in path.rglob("*.sol"):
                if any(part in EXCLUDED_DIRS for part in candidate.parts):
                    continue
                if candidate.is_file():
                    files.append(candidate)
            continue
        raise DetectionError(f"input path is not a file or directory: {raw}")
    return sorted(set(files), key=lambda item: str(item))


def build_report(files: list[Path], errors: list[str] | None = None) -> dict[str, Any]:
    output_errors = list(errors or [])
    if not files and not output_errors:
        output_errors.append("no Solidity files found")
    findings: list[dict[str, Any]] = []
    for path in files:
        findings.extend(analyze_source(path))
    return {
        "schema": "openwatch.findings.v1",
        "detector_id": DETECTOR_ID,
        "vuln_class": VULN_CLASS,
        "status": "error" if output_errors else ("review-needed" if findings else "pass"),
        "summary": {
            "files_scanned": len(files),
            "findings": len(findings),
            "high_or_critical": sum(1 for finding in findings if finding.get("severity") in FAIL_SEVERITIES),
        },
        "findings": findings,
        "errors": output_errors,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", help="Solidity file or directory to scan")
    parser.add_argument("--report", help="write the JSON report to this path")
    args = parser.parse_args(argv)
    report_path = Path(args.report) if args.report else None
    try:
        files = collect_solidity_files(args.paths)
        report = build_report(files)
    except DetectionError as err:
        report = build_report([], [str(err)])
    payload = json.dumps(report, indent=2, sort_keys=True)
    print(payload)
    if report_path:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(payload + "\n", encoding="utf-8")
    if report["status"] == "error":
        return 2
    return 1 if report["summary"]["high_or_critical"] else 0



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
