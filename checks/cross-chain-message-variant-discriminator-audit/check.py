#!/usr/bin/env python3
"""Offline detector for authenticated-payload unchecked-variant Solidity bugs."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


DETECTOR = "cross-chain-message-variant-discriminator-audit"
VULN_CLASS = "authenticated-payload-unchecked-variant"
SCHEMA = "openwatch.findings.v1"

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
FUNC_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
STRUCT_RE = re.compile(r"\bstruct\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{", re.M)
ENUM_RE = re.compile(r"\benum\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{", re.M)
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
REQUIRE_IF_RE = re.compile(r"\b(?P<kind>require|assert|if)\s*\(", re.M)
CALL_RE = re.compile(r"(?:\.\s*)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(")
CONSTANT_NAME_RE = re.compile(r"\b[A-Z][A-Z0-9_]{2,}\b")
CONSTANT_DECL_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]*\])?"
    r"(?:\s+(?:public|private|internal|external|immutable|override))*"
    r"\s+constant\s+(?P<name>[A-Z][A-Z0-9_]*)\b",
    re.M,
)
DISCRIMINATOR_NAME_RE = re.compile(
    r"(?:variant|kind|category|class|flags?|version|mode|tag|schema|msgtype|messageType|type)",
    re.I,
)
VERIFICATION_NAME_SHAPE_RE = re.compile(
    r"(?:verif|proof|prove|valid|auth|recover|attest|sign|merkle|witness|check)",
    re.I,
)
HASH_OR_DOMAIN_RE = re.compile(r"(?:keccak256|sha256|ripemd160|abi\.encode|abi\.encodePacked|_hashTypedData)", re.S)
NON_BOOLEAN_CALL_NAMES = {"keccak256", "sha256", "ripemd160", "encode", "encodePacked", "_hashTypedData"}
ABI_DECODE_RE = re.compile(
    r"(?P<lhs>.*?)=\s*abi\.decode\s*\(\s*(?P<src>[A-Za-z_][A-Za-z0-9_]*)\s*,\s*"
    r"\((?P<types>.*?)\)\s*\)\s*;?\s*$",
    re.S,
)
DECL_ASSIGN_RE = re.compile(
    r"^\s*(?P<type>[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]*\])?)"
    r"(?:\s+(?:memory|calldata|storage|payable))*\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=",
    re.S,
)
MANUAL_PARSE_RE = re.compile(
    r"\b(?P<type>address|bool|u?int\d{0,3}|bytes\d{1,2}|[A-Za-z_][A-Za-z0-9_]*)"
    r"(?:\s+(?:memory|calldata|storage|payable))*\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<rhs>[^;]*);",
    re.S,
)
LOCAL_DECL_RE = re.compile(
    r"^\s*(?P<type>address|bool|u?int\d{0,3}|bytes\d{1,2}|[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]*\])?)"
    r"(?:\s+(?:memory|calldata|storage|payable))*\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:[;=]|$)",
    re.S,
)
ASSEMBLY_RE = re.compile(r"\bassembly\b(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*\{", re.M)
YUL_ASSIGN_RE = re.compile(r"(?:\blet\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*:=", re.M)
YUL_SOURCE_READ_RE = re.compile(r"\b(?:calldataload|mload|byte|shr|and)\s*\(", re.M)
ASSIGN_CALL_RE = re.compile(
    r"^\s*(?:(?P<type>bool)\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<expr>.+\([^;]*\))\s*;?\s*$",
    re.S,
)
VIEWISH_RE = re.compile(r"\b(?:view|pure)\b")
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
    "indexed",
}


@dataclass(frozen=True)
class Block:
    name: str
    start: int
    body_start: int
    end: int
    header: str
    body: str


@dataclass(frozen=True)
class StructField:
    name: str
    type_name: str


@dataclass(frozen=True)
class DecodedField:
    expr: str
    name: str
    type_name: str
    source: str
    discriminator: bool


@dataclass(frozen=True)
class DecodedObject:
    source: str
    start: int
    evidence: str
    fields: tuple[DecodedField, ...]


@dataclass(frozen=True)
class Verification:
    offset: int
    line: int
    evidence: str
    sources: tuple[str, ...]
    name_shaped: bool


@dataclass(frozen=True)
class ControlCondition:
    kind: str
    condition: str
    offset: int
    gates_execution: bool


@dataclass(frozen=True)
class Sink:
    offset: int
    line: int
    evidence: str


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def compact(text: str, limit: int = 240) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def find_matching_pair(text: str, open_index: int, open_char: str, close_char: str) -> int:
    if open_index < 0:
        return -1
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


def split_top_level(text: str, separator: str = ",") -> list[str]:
    parts: list[str] = []
    start = 0
    paren_depth = 0
    bracket_depth = 0
    angle_depth = 0
    for index, char in enumerate(text):
        if char == "(":
            paren_depth += 1
        elif char == ")" and paren_depth:
            paren_depth -= 1
        elif char == "[":
            bracket_depth += 1
        elif char == "]" and bracket_depth:
            bracket_depth -= 1
        elif char == "<":
            angle_depth += 1
        elif char == ">" and angle_depth:
            angle_depth -= 1
        elif char == separator and paren_depth == 0 and bracket_depth == 0 and angle_depth == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def split_statements(text: str) -> list[tuple[int, str]]:
    statements: list[tuple[int, str]] = []
    start = 0
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    for index, char in enumerate(text):
        if char == "(":
            paren_depth += 1
        elif char == ")" and paren_depth:
            paren_depth -= 1
        elif char == "[":
            bracket_depth += 1
        elif char == "]" and bracket_depth:
            bracket_depth -= 1
        elif char == "{":
            brace_depth += 1
        elif char == "}" and brace_depth:
            brace_depth -= 1
        elif char == ";" and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            statements.append((start, text[start : index + 1]))
            start = index + 1
    tail = text[start:]
    if tail.strip():
        statements.append((start, tail))
    return statements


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


def extract_enum_names(code: str) -> set[str]:
    return {match.group("name") for match in ENUM_RE.finditer(code)}


def extract_structs(code: str) -> dict[str, list[StructField]]:
    structs: dict[str, list[StructField]] = {}
    for match in STRUCT_RE.finditer(code):
        brace = code.find("{", match.end() - 1)
        end = find_matching_pair(code, brace, "{", "}")
        if end == -1:
            continue
        fields: list[StructField] = []
        for raw_decl in code[brace + 1 : end].split(";"):
            decl = raw_decl.strip()
            if not decl or "(" in decl or "=>" in decl:
                continue
            words = [word for word in IDENT_RE.findall(decl) if word not in QUALIFIER_WORDS]
            if len(words) < 2:
                continue
            fields.append(StructField(name=words[-1], type_name=" ".join(words[:-1])))
        structs[match.group("name")] = fields
    return structs


def visibility_of(block: Block) -> str:
    for visibility in ("external", "public", "internal", "private"):
        if re.search(rf"\b{visibility}\b", block.header):
            return visibility
    return "unknown"


def is_viewish(block: Block) -> bool:
    return bool(VIEWISH_RE.search(block.header))


def extract_param_types(block: Block) -> dict[str, str]:
    open_paren = block.header.find("(")
    close_paren = find_matching_pair(block.header, open_paren, "(", ")") if open_paren != -1 else -1
    if close_paren == -1:
        return {}
    params: dict[str, str] = {}
    for raw in split_top_level(block.header[open_paren + 1 : close_paren]):
        words = [word for word in IDENT_RE.findall(raw) if word not in QUALIFIER_WORDS]
        if len(words) >= 2:
            params[words[-1]] = " ".join(words[:-1])
    return params


def dynamic_bytes_params(params: dict[str, str]) -> set[str]:
    names: set[str] = set()
    for name, type_name in params.items():
        normalized = re.sub(r"\s+", " ", type_name)
        if re.fullmatch(r"bytes", normalized) or normalized.endswith(" bytes") or " bytes " in f" {normalized} ":
            names.add(name)
    return names


def type_is_address(type_name: str) -> bool:
    return bool(re.search(r"\baddress\b", type_name))


def integer_bits(type_name: str) -> int | None:
    match = re.search(r"\bu?int(?P<bits>\d{0,3})\b", type_name)
    if not match:
        return None
    return int(match.group("bits") or "256")


def bytes_bits(type_name: str) -> int | None:
    match = re.search(r"\bbytes(?P<size>\d{1,2})\b", type_name)
    if not match:
        return None
    return int(match.group("size")) * 8


def type_is_numeric_value(type_name: str) -> bool:
    bits = integer_bits(type_name)
    return bits is not None and bits >= 128


def type_is_small_scalar(type_name: str, enum_names: set[str]) -> bool:
    base = type_name.rsplit(".", 1)[-1].strip()
    if base in enum_names or base == "bool":
        return True
    bits = integer_bits(type_name)
    if bits is not None:
        return bits <= 64
    byte_bits = bytes_bits(type_name)
    return byte_bits is not None and byte_bits <= 64


def expr_pattern(expr: str) -> str:
    if "." in expr:
        head, tail = expr.split(".", 1)
        return rf"\b{re.escape(head)}\s*\.\s*{re.escape(tail)}\b"
    return rf"\b{re.escape(expr)}\b"


def expression_compared_or_masked(text: str, expr: str) -> bool:
    pattern = expr_pattern(expr)
    constant = r"(?:[A-Z][A-Z0-9_]{2,}|\d+)"
    return bool(
        re.search(rf"{pattern}\s*(?:&|\||\^|==|!=|<=|>=|<|>)\s*{constant}", text, re.S)
        or re.search(rf"{constant}\s*(?:&|\||\^|==|!=|<=|>=|<|>)\s*{pattern}", text, re.S)
    )


def field_is_discriminator(field: StructField, expr: str, code: str, enum_names: set[str], constants: set[str]) -> bool:
    if field.type_name.rsplit(".", 1)[-1].strip() in enum_names:
        return True
    if DISCRIMINATOR_NAME_RE.search(field.name):
        return True
    if expression_compared_or_masked(code, expr):
        return True
    return type_is_small_scalar(field.type_name, enum_names) and bool(constants)


def parse_decl_item(item: str, fallback_type: str | None = None) -> tuple[str, str] | None:
    words = [word for word in IDENT_RE.findall(item) if word not in QUALIFIER_WORDS]
    if len(words) >= 2:
        return " ".join(words[:-1]), words[-1]
    if len(words) == 1 and fallback_type:
        return fallback_type, words[0]
    return None


def collect_local_types(block: Block) -> dict[str, str]:
    types: dict[str, str] = {}
    for _, statement in split_statements(block.body):
        match = LOCAL_DECL_RE.search(statement.strip())
        if match:
            types.setdefault(match.group("name"), match.group("type"))
    return types


def source_read_in_assembly(rhs: str, source: str) -> bool:
    return bool(
        YUL_SOURCE_READ_RE.search(rhs)
        and (
            re.search(rf"\b{re.escape(source)}\b", rhs)
            or re.search(rf"\b{re.escape(source)}\s*\.\s*(?:offset|length)\b", rhs)
        )
    )


def iter_assembly_blocks(body: str) -> list[tuple[int, int, str]]:
    blocks: list[tuple[int, int, str]] = []
    for match in ASSEMBLY_RE.finditer(body):
        brace = body.find("{", match.start())
        end = find_matching_pair(body, brace, "{", "}")
        if brace == -1 or end == -1:
            continue
        blocks.append((brace + 1, end, body[brace + 1 : end]))
    return blocks


def iter_yul_assignments(assembly_body: str) -> list[tuple[int, str, str]]:
    matches = list(YUL_ASSIGN_RE.finditer(assembly_body))
    assignments: list[tuple[int, str, str]] = []
    for index, match in enumerate(matches):
        rhs_end = matches[index + 1].start() if index + 1 < len(matches) else len(assembly_body)
        assignments.append((match.start(), match.group("name"), assembly_body[match.end() : rhs_end]))
    return assignments


def decoded_fields_for_struct(
    alias: str,
    struct_name: str,
    source: str,
    structs: dict[str, list[StructField]],
    enum_names: set[str],
    constants: set[str],
    code: str,
) -> tuple[DecodedField, ...]:
    fields: list[DecodedField] = []
    for field in structs.get(struct_name, []):
        expr = f"{alias}.{field.name}"
        fields.append(
            DecodedField(
                expr=expr,
                name=field.name,
                type_name=field.type_name,
                source=source,
                discriminator=field_is_discriminator(field, expr, code, enum_names, constants),
            )
        )
    return tuple(fields)


def extract_abi_decodes(
    block: Block,
    params: dict[str, str],
    structs: dict[str, list[StructField]],
    enum_names: set[str],
    constants: set[str],
    code: str,
) -> list[DecodedObject]:
    bytes_inputs = dynamic_bytes_params(params)
    decoded: list[DecodedObject] = []
    for offset, statement in split_statements(block.body):
        if "abi.decode" not in statement:
            continue
        match = ABI_DECODE_RE.search(statement.strip())
        if not match:
            continue
        source = match.group("src")
        if source not in bytes_inputs:
            continue
        lhs = match.group("lhs").strip()
        type_items = split_top_level(match.group("types"))
        fields: tuple[DecodedField, ...] = ()

        struct_decl = parse_decl_item(lhs)
        if struct_decl and len(type_items) == 1 and type_items[0].strip() in structs:
            struct_name, alias = struct_decl
            decode_type = type_items[0].strip()
            if struct_name != decode_type and struct_name not in structs:
                struct_name = decode_type
            fields = decoded_fields_for_struct(alias, struct_name, source, structs, enum_names, constants, code)
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", lhs) and len(type_items) == 1 and type_items[0].strip() in structs:
            fields = decoded_fields_for_struct(lhs, type_items[0].strip(), source, structs, enum_names, constants, code)
        elif lhs.startswith("(") and lhs.endswith(")"):
            lhs_items = split_top_level(lhs[1:-1])
            field_list: list[DecodedField] = []
            for index, item in enumerate(lhs_items):
                fallback = type_items[index].strip() if index < len(type_items) else None
                parsed = parse_decl_item(item, fallback)
                if not parsed:
                    continue
                type_name, name = parsed
                field = StructField(name=name, type_name=type_name)
                field_list.append(
                    DecodedField(
                        expr=name,
                        name=name,
                        type_name=type_name,
                        source=source,
                        discriminator=field_is_discriminator(field, name, code, enum_names, constants),
                    )
                )
            fields = tuple(field_list)

        if fields:
            decoded.append(
                DecodedObject(
                    source=source,
                    start=offset,
                    evidence=compact(statement),
                    fields=fields,
                )
            )
    return decoded


def extract_manual_decodes(
    block: Block,
    params: dict[str, str],
    enum_names: set[str],
    constants: set[str],
    code: str,
) -> list[DecodedObject]:
    bytes_inputs = dynamic_bytes_params(params)
    local_types = collect_local_types(block)
    by_source: dict[str, list[tuple[int, DecodedField, str]]] = {}
    for match in MANUAL_PARSE_RE.finditer(block.body):
        statement = match.group(0)
        rhs = match.group("rhs")
        for source in bytes_inputs:
            source_read = bool(
                re.search(rf"\b{re.escape(source)}\s*\[", rhs)
                or re.search(rf"\b{re.escape(source)}\s*\.\s*(?:offset|length)\b", rhs)
                or (source in rhs and re.search(r"\b(?:mload|calldataload)\s*\(", rhs))
            )
            if not source_read:
                continue
            type_name = match.group("type")
            name = match.group("name")
            field = StructField(name=name, type_name=type_name)
            by_source.setdefault(source, []).append(
                (
                    match.start(),
                    DecodedField(
                        expr=name,
                        name=name,
                        type_name=type_name,
                        source=source,
                        discriminator=field_is_discriminator(field, name, code, enum_names, constants),
                    ),
                    compact(statement),
                )
            )
    for assembly_start, assembly_end, assembly_body in iter_assembly_blocks(block.body):
        for assignment_start, name, rhs in iter_yul_assignments(assembly_body):
            type_name = local_types.get(name)
            if not type_name:
                continue
            for source in bytes_inputs:
                if not source_read_in_assembly(rhs, source):
                    continue
                field = StructField(name=name, type_name=type_name)
                by_source.setdefault(source, []).append(
                    (
                        assembly_end + 1,
                        DecodedField(
                            expr=name,
                            name=name,
                            type_name=type_name,
                            source=source,
                            discriminator=field_is_discriminator(field, name, code, enum_names, constants),
                        ),
                        compact(f"{name} := {rhs}"),
                    )
                )
                break
    decoded: list[DecodedObject] = []
    for source, items in by_source.items():
        if len(items) < 2:
            continue
        start = min(item[0] for item in items)
        decoded.append(
            DecodedObject(
                source=source,
                start=start,
                evidence="; ".join(item[2] for item in items[:4]),
                fields=tuple(item[1] for item in items),
            )
        )
    return decoded


def extract_decodes(
    block: Block,
    params: dict[str, str],
    structs: dict[str, list[StructField]],
    enum_names: set[str],
    constants: set[str],
    code: str,
) -> list[DecodedObject]:
    return extract_abi_decodes(block, params, structs, enum_names, constants, code) + extract_manual_decodes(
        block, params, enum_names, constants, code
    )


def skip_whitespace(text: str, index: int) -> int:
    while index < len(text) and text[index].isspace():
        index += 1
    return index


def extract_following_statement(text: str, index: int) -> tuple[int, str]:
    start = skip_whitespace(text, index)
    if start >= len(text):
        return start, ""
    if text[start] == "{":
        end = find_matching_pair(text, start, "{", "}")
        if end == -1:
            return len(text), text[start:]
        return end + 1, text[start : end + 1]
    semicolon = text.find(";", start)
    if semicolon == -1:
        return len(text), text[start:]
    return semicolon + 1, text[start : semicolon + 1]


def extract_else_statement(text: str, index: int) -> tuple[int, str]:
    start = skip_whitespace(text, index)
    if not text.startswith("else", start):
        return start, ""
    end = start + len("else")
    if end < len(text) and (text[end].isalnum() or text[end] == "_"):
        return start, ""
    return extract_following_statement(text, end)


def statement_reverts(statement: str) -> bool:
    return bool(re.search(r"\brevert\b", statement))


def condition_looks_negated(condition: str) -> bool:
    stripped = condition.strip()
    return bool(
        stripped.startswith("!")
        or re.search(r"(?:==\s*false|false\s*==|!=\s*true|true\s*!=)", stripped)
    )


def if_condition_gates_execution(condition: str, then_statement: str, else_statement: str) -> bool:
    negated = condition_looks_negated(condition)
    if statement_reverts(then_statement) and negated:
        return True
    if else_statement and statement_reverts(else_statement) and not negated:
        return True
    return False


def extract_control_conditions(text: str) -> list[ControlCondition]:
    conditions: list[ControlCondition] = []
    for match in REQUIRE_IF_RE.finditer(text):
        kind = match.group("kind")
        open_paren = text.find("(", match.start())
        close_paren = find_matching_pair(text, open_paren, "(", ")")
        if close_paren != -1:
            condition = text[open_paren + 1 : close_paren]
            gates_execution = kind in {"require", "assert"}
            if kind == "if":
                then_end, then_statement = extract_following_statement(text, close_paren + 1)
                _, else_statement = extract_else_statement(text, then_end)
                gates_execution = if_condition_gates_execution(condition, then_statement, else_statement)
            conditions.append(
                ControlCondition(
                    kind=kind,
                    condition=condition,
                    offset=match.start(),
                    gates_execution=gates_execution,
                )
            )
    return conditions


def extract_conditions(text: str) -> list[tuple[str, int]]:
    return [(item.condition, item.offset) for item in extract_control_conditions(text)]


def call_name_is_non_boolean(name: str) -> bool:
    if name in NON_BOOLEAN_CALL_NAMES:
        return True
    return bool(re.fullmatch(r"(?:address|bool|string|bytes\d{0,2}|u?int\d{0,3})", name))


def iter_call_arguments(expr: str) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    for match in CALL_RE.finditer(expr):
        open_paren = expr.find("(", match.start())
        close_paren = find_matching_pair(expr, open_paren, "(", ")")
        if open_paren == -1 or close_paren == -1:
            continue
        calls.append((match.group("name"), expr[open_paren + 1 : close_paren]))
    return calls


def bytes_inputs_mentioned(text: str, bytes_inputs: set[str]) -> set[str]:
    return {name for name in bytes_inputs if re.search(rf"\b{re.escape(name)}\b", text)}


def verification_expr_profile(expr: str, bytes_inputs: set[str]) -> tuple[tuple[str, ...], bool] | None:
    sources: set[str] = set()
    name_shaped = False
    for name, arguments in iter_call_arguments(expr):
        if call_name_is_non_boolean(name):
            continue
        mentioned = bytes_inputs_mentioned(arguments, bytes_inputs)
        if not mentioned:
            continue
        sources.update(mentioned)
        if VERIFICATION_NAME_SHAPE_RE.search(name):
            name_shaped = True
    if not sources:
        return None
    return tuple(sorted(sources)), name_shaped


def extract_verifications(block: Block, params: dict[str, str], code: str) -> list[Verification]:
    bytes_inputs = dynamic_bytes_params(params)
    local_types = collect_local_types(block)
    assigned: dict[str, Verification] = {}
    for offset, statement in split_statements(block.body):
        if "abi.decode" in statement:
            continue
        match = ASSIGN_CALL_RE.search(statement.strip())
        if not match:
            continue
        if match.group("type") != "bool" and local_types.get(match.group("name")) != "bool":
            continue
        expr = match.group("expr")
        profile = verification_expr_profile(expr, bytes_inputs)
        if profile:
            sources, name_shaped = profile
            assigned[match.group("name")] = Verification(
                offset=offset,
                line=line_for(code, block.body_start + offset),
                evidence=compact(statement),
                sources=sources,
                name_shaped=name_shaped,
            )

    verifications: list[Verification] = []
    for condition_info in extract_control_conditions(block.body):
        if not condition_info.gates_execution:
            continue
        condition = condition_info.condition
        offset = condition_info.offset
        profile = verification_expr_profile(condition, bytes_inputs)
        if profile:
            sources, name_shaped = profile
            verifications.append(
                Verification(
                    offset=offset,
                    line=line_for(code, block.body_start + offset),
                    evidence=compact(condition),
                    sources=sources,
                    name_shaped=name_shaped,
                )
            )
            continue
        for name, assigned_verification in assigned.items():
            if assigned_verification.offset < offset and re.search(rf"\b{re.escape(name)}\b", condition):
                verifications.append(
                    Verification(
                        offset=offset,
                        line=assigned_verification.line,
                        evidence=f"{assigned_verification.evidence} gated by {compact(condition)}",
                        sources=assigned_verification.sources,
                        name_shaped=assigned_verification.name_shaped,
                    )
                )
                break
    return verifications


def condition_reads_discriminator(condition: str, fields: tuple[DecodedField, ...]) -> bool:
    for field in fields:
        if not field.discriminator:
            continue
        if re.search(expr_pattern(field.expr), condition):
            return True
    return False


def segment_has_discriminator_guard(segment: str, fields: tuple[DecodedField, ...]) -> bool:
    return any(condition_reads_discriminator(condition, fields) for condition, _ in extract_conditions(segment))


def source_bound_to_constant_before_verify(block_body: str, source: str, verification: Verification) -> bool:
    segment = block_body[: verification.offset] + " " + verification.evidence
    if not re.search(rf"\b{re.escape(source)}\b", segment):
        return False
    if not CONSTANT_NAME_RE.search(segment):
        return False
    if not HASH_OR_DOMAIN_RE.search(segment):
        return False
    for statement in segment.split(";"):
        if re.search(rf"\b{re.escape(source)}\b", statement) and CONSTANT_NAME_RE.search(statement) and HASH_OR_DOMAIN_RE.search(statement):
            return True
    return False


def typed_data_binds_discriminator(
    block_body: str,
    decoded: DecodedObject,
    verification: Verification,
) -> bool:
    if verification.offset <= decoded.start:
        return False
    segment = block_body[decoded.start : verification.offset]
    if not CONSTANT_NAME_RE.search(segment):
        return False
    if not HASH_OR_DOMAIN_RE.search(segment):
        return False
    for field in decoded.fields:
        if field.discriminator and re.search(expr_pattern(field.expr), segment):
            return True
    return False


def expr_present(statement: str, exprs: set[str]) -> bool:
    return any(re.search(expr_pattern(expr), statement) for expr in exprs)


def alias_from_assignment(statement: str, fields: tuple[DecodedField, ...]) -> tuple[str, str] | None:
    decl = DECL_ASSIGN_RE.search(statement.strip())
    if not decl:
        return None
    type_name = decl.group("type")
    name = decl.group("name")
    for field in fields:
        if re.search(expr_pattern(field.expr), statement):
            if type_is_address(type_name) or type_is_address(field.type_name):
                return "address", name
            if type_is_numeric_value(type_name) or type_is_numeric_value(field.type_name):
                return "numeric", name
    return None


def statement_is_generic_value_sink(statement: str, address_exprs: set[str], numeric_exprs: set[str]) -> bool:
    stripped = statement.strip()
    if not stripped:
        return False
    if re.match(r"^(?:emit|return|revert|require|assert|if)\b", stripped):
        return False
    if "abi.decode" in stripped or "staticcall" in stripped:
        return False
    if HASH_OR_DOMAIN_RE.search(stripped):
        return False
    if ".call" in stripped and "value" in stripped and expr_present(stripped, numeric_exprs):
        return True
    declaration_assignment = bool(DECL_ASSIGN_RE.search(stripped))
    if declaration_assignment:
        return False
    if not CALL_RE.search(stripped):
        return False
    return expr_present(stripped, address_exprs) and expr_present(stripped, numeric_exprs)


def find_sinks(decoded: DecodedObject, block: Block, code: str) -> list[Sink]:
    if is_viewish(block):
        return []
    address_exprs = {field.expr for field in decoded.fields if type_is_address(field.type_name)}
    numeric_exprs = {
        field.expr
        for field in decoded.fields
        if type_is_numeric_value(field.type_name) and not field.discriminator
    }
    if not address_exprs or not numeric_exprs:
        return []

    sinks: list[Sink] = []
    for offset, statement in split_statements(block.body[decoded.start :]):
        absolute = decoded.start + offset
        if "abi.decode" in statement:
            continue
        alias = alias_from_assignment(statement, decoded.fields)
        if alias:
            role, name = alias
            if role == "address":
                address_exprs.add(name)
            elif role == "numeric":
                numeric_exprs.add(name)
            continue
        if statement_is_generic_value_sink(statement, address_exprs, numeric_exprs):
            sinks.append(
                Sink(
                    offset=absolute,
                    line=line_for(code, block.body_start + absolute),
                    evidence=compact(statement),
                )
            )
    return sinks


def secondary_signals(code: str, decoded: DecodedObject) -> list[str]:
    signals: list[str] = []
    for field in decoded.fields:
        if not field.discriminator:
            continue
        if expression_compared_or_masked(code, field.expr):
            signals.append(f"{field.expr} is compared or masked against a constant elsewhere")
        elif type_is_small_scalar(field.type_name, extract_enum_names(code)):
            signals.append(f"{field.expr} has small-scalar or enum discriminator shape")
    return signals


def make_finding(path: Path, block: Block, decoded: DecodedObject, verification: Verification, sink: Sink, code: str) -> dict[str, Any]:
    discriminators = [field.expr for field in decoded.fields if field.discriminator]
    return {
        "vuln_class": VULN_CLASS,
        "file": str(path),
        "line": min(verification.line, sink.line),
        "function": block.name,
        "decoded_source": decoded.source,
        "discriminator": ", ".join(discriminators),
        "sink": sink.evidence,
        "missing_guard": (
            "The decoded message discriminator is not constrained before the function releases value"
        ),
        "severity": "HIGH",
        "confidence": "high" if verification.name_shaped else "medium",
        "exploit_sketch": (
            f"{block.name} gates execution on a bytes-flow-linked verification over {decoded.source}, decodes that payload, "
            "then reaches a value-moving call using decoded address and amount fields without first constraining the decoded "
            "variant discriminator. A valid proof over the wrong message kind can be consumed by this branch."
        ),
        "evidence": {
            "verification": verification.evidence,
            "verification_sources": list(verification.sources),
            "verification_name_hint": verification.name_shaped,
            "decode": decoded.evidence,
            "discriminators": discriminators,
            "sink": sink.evidence,
            "secondary_signals": secondary_signals(code, decoded),
        },
    }


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8", errors="ignore")
    code = strip_comments_and_strings(raw)
    structs = extract_structs(code)
    enum_names = extract_enum_names(code)
    constants = {match.group("name") for match in CONSTANT_DECL_RE.finditer(code)}
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()

    for block in extract_functions(code):
        if visibility_of(block) not in {"external", "public", "unknown"}:
            continue
        params = extract_param_types(block)
        decodes = extract_decodes(block, params, structs, enum_names, constants, code)
        if not decodes:
            continue
        verifications = extract_verifications(block, params, code)
        if not verifications:
            continue
        for decoded in decodes:
            if not any(field.discriminator for field in decoded.fields):
                continue
            sinks = find_sinks(decoded, block, code)
            for sink in sinks:
                prior_verifications = [
                    item for item in verifications if item.offset < sink.offset and decoded.source in item.sources
                ]
                if not prior_verifications:
                    continue
                verification = prior_verifications[-1]
                if source_bound_to_constant_before_verify(block.body, decoded.source, verification):
                    continue
                if typed_data_binds_discriminator(block.body, decoded, verification):
                    continue
                guard_start = max(decoded.start, verification.offset)
                if segment_has_discriminator_guard(block.body[guard_start : sink.offset], decoded.fields):
                    continue
                key = (str(path), block.name, decoded.source, sink.evidence)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(make_finding(path, block, decoded, verification, sink, code))
    return findings


def iter_solidity_files(paths: list[str]) -> tuple[list[Path], list[dict[str, str]]]:
    files: list[Path] = []
    errors: list[dict[str, str]] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if not path.exists():
            errors.append({"file": str(path), "error": "path does not exist"})
            continue
        if path.is_dir():
            for candidate in sorted(path.rglob("*.sol")):
                if any(part in EXCLUDED_DIRS for part in candidate.parts):
                    continue
                files.append(candidate)
        elif path.is_file() and path.suffix == ".sol":
            files.append(path)
        elif path.is_file():
            errors.append({"file": str(path), "error": "not a Solidity file"})
    return sorted(set(files)), errors


def build_output(paths: list[str]) -> dict[str, Any]:
    files, errors = iter_solidity_files(paths)
    findings: list[dict[str, Any]] = []
    for path in files:
        try:
            findings.extend(scan_file(path))
        except OSError as exc:
            errors.append({"file": str(path), "error": str(exc)})
    if not files and not errors:
        errors.append({"file": "", "error": "no Solidity files found"})
    findings.sort(key=lambda item: (item.get("file", ""), item.get("line", 0), item.get("function", "")))
    return {
        "schema": SCHEMA,
        "detector": DETECTOR,
        "status": "error" if errors else ("review-needed" if findings else "pass"),
        "findings": findings,
        "errors": errors,
        "summary": {
            "files_scanned": len(files),
            "finding_count": len(findings),
            "high_or_critical_count": sum(1 for item in findings if item.get("severity") in {"HIGH", "CRITICAL"}),
        },
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Detect authenticated-payload unchecked-variant Solidity message consumers."
    )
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
