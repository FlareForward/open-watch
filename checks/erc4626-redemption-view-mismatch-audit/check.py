#!/usr/bin/env python3
"""Read-only lexical screen for ERC-4626 redemption-view mismatches."""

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
        return typed_root.join(value.split(root))
    if prefix not in value:
        return value
    if field in _MESSAGE_FIELDS:
        displayed_prefix = typed_root.rstrip("/\\") + os.sep
        return displayed_prefix.join(value.split(prefix))
    return "/".join("".join(value.split(prefix)).split(os.sep))
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence


RULE_ID = "ERC4626-REDEMPTION-VIEW-MISMATCH"
DETECTOR = "erc4626-redemption-view-mismatch-audit"
SEVERITY = "MEDIUM"
ASSESSMENT = "lexical screen, not proof"
EXCLUDED_DIRS = {
    ".git",
    "artifacts",
    "broadcast",
    "cache",
    "coverage",
    "lib",
    "node_modules",
    "out",
}

COMMENT_OR_STRING_RE = re.compile(
    r"//[^\n]*(?:\n|$)|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'"
)
FUNCTION_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_]\w*)\s*\(")
TYPE_BLOCK_RE = re.compile(
    r"\b(?P<kind>interface|contract|library|struct)\s+(?P<name>[A-Za-z_]\w*)\b(?P<header>[^;{]*)\{"
)
IDENTIFIER_RE = re.compile(r"^[A-Za-z_]\w*$")
NUMBER_RE = re.compile(r"^(?:0[xX][0-9A-Fa-f_]+|[0-9][0-9_]*(?:\.[0-9_]+)?(?:[eE][0-9_]+)?)$")
ASSIGNMENT_RE = re.compile(
    r"(?<![=!<>])(?P<lhs>\b[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)"
    r"\s*(?P<op>\+=|=)(?!=)\s*(?P<rhs>[^;]+);",
    re.S,
)
RETURN_RE = re.compile(r"\breturn\s+(?P<expr>[^;]+);", re.S)
DECLARATION_RE = re.compile(
    r"(?<![.\w])(?P<type>[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)?(?:\s*\[\s*\])?)"
    r"(?:\s+(?:public|private|internal|external|constant|immutable|storage|memory|calldata))*"
    r"\s+(?P<name>[A-Za-z_]\w*)\s*(?:=[^;]*)?;",
    re.S,
)
MAPPING_DECL_RE = re.compile(
    r"\bmapping\s*\((?P<inside>[^;]+)\)"
    r"(?:\s+(?:public|private|internal|external|constant|immutable))*"
    r"\s+(?P<name>[A-Za-z_]\w*)\s*;",
    re.S,
)
METHOD_MENTION_RE = re.compile(
    r"\.\s*(?:convertToAssets|convertToShares|previewRedeem|maxWithdraw|balanceOf)\s*\(",
    re.I,
)
UNRESOLVED_CALL_RE = re.compile(r"\b(?:value|assets?|nav|worth|redeem|withdraw|convert|shares?)\b", re.I)

QUALIFIERS = {
    "calldata",
    "constant",
    "external",
    "immutable",
    "indexed",
    "internal",
    "memory",
    "override",
    "payable",
    "private",
    "public",
    "storage",
    "view",
    "virtual",
}
PRIMITIVE_TYPES = {
    "address",
    "bool",
    "bytes",
    "bytes32",
    "int",
    "string",
    "uint",
}


@dataclass(frozen=True)
class FunctionBlock:
    scope: str
    lookup_scopes: tuple[str, ...]
    name: str
    start: int
    header_end: int
    body_start: int
    end: int
    header: str
    body: str
    params: tuple[str, ...]
    param_types: tuple[str, ...]
    return_names: tuple[str, ...]

    @property
    def arity(self) -> int:
        return len(self.params)


@dataclass(frozen=True)
class Term:
    kind: str
    receiver: str = ""
    deps: tuple[str, ...] = ()
    offset: int = -1
    evidence: str = ""


@dataclass(frozen=True)
class TypeContext:
    erc_types: frozenset[str]
    struct_fields: dict[str, dict[str, str]]
    state_symbols: dict[str, str]


@dataclass
class EvalContext:
    function: FunctionBlock
    symbols: dict[str, str]
    aliases: dict[str, str]
    param_indexes: dict[str, int]
    types: TypeContext
    summaries: dict[tuple[str, str, int], frozenset[Term]]
    functions_by_key: dict[tuple[str, str, int], list[FunctionBlock]]


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def compact(text: str, limit: int = 260) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def find_matching(text: str, opening: int, left: str, right: str) -> int:
    depth = 0
    for index in range(opening, len(text)):
        char = text[index]
        if char == left:
            depth += 1
        elif char == right:
            depth -= 1
            if depth == 0:
                return index
    return -1


def split_top_level(text: str, delimiter: str = ",") -> list[str]:
    parts: list[str] = []
    start = 0
    parens = brackets = braces = 0
    for index, char in enumerate(text):
        if char == "(":
            parens += 1
        elif char == ")":
            parens -= 1
        elif char == "[":
            brackets += 1
        elif char == "]":
            brackets -= 1
        elif char == "{":
            braces += 1
        elif char == "}":
            braces -= 1
        elif char == delimiter and parens == brackets == braces == 0:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return [part.strip() for part in parts if part.strip()]


def strip_outer_parentheses(expr: str) -> str:
    value = expr.strip()
    while value.startswith("("):
        closing = find_matching(value, 0, "(", ")")
        if closing != len(value) - 1:
            break
        value = value[1:-1].strip()
    return value


def normalize_type(type_name: str) -> str:
    value = re.sub(r"\s+", "", type_name)
    value = re.sub(r"\[.*\]$", "[]", value)
    return value.split(".")[-1]


def parse_parameter_list(text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    names: list[str] = []
    types: list[str] = []
    for index, item in enumerate(split_top_level(text)):
        tokens = [token for token in re.findall(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?|\[\]", item) if token not in QUALIFIERS]
        if not tokens:
            names.append(f"__unnamed_{index}")
            types.append("")
            continue
        candidate = tokens[-1]
        if len(tokens) == 1 or candidate in PRIMITIVE_TYPES or re.fullmatch(r"u?int\d*|bytes\d+", candidate):
            names.append(f"__unnamed_{index}")
            types.append(normalize_type(tokens[0]))
        else:
            names.append(candidate)
            types.append(normalize_type(tokens[0]))
    return tuple(names), tuple(types)


def parse_return_names(header_tail: str) -> tuple[str, ...]:
    match = re.search(r"\breturns\s*\(", header_tail)
    if not match:
        return ()
    opening = header_tail.find("(", match.start())
    closing = find_matching(header_tail, opening, "(", ")")
    if closing == -1:
        return ()
    names: list[str] = []
    for item in split_top_level(header_tail[opening + 1 : closing]):
        tokens = [token for token in re.findall(r"[A-Za-z_]\w*", item) if token not in QUALIFIERS]
        if len(tokens) >= 2:
            names.append(tokens[-1])
    return tuple(names)


def contract_scopes(code: str) -> list[tuple[str, int, int]]:
    scopes: list[tuple[str, int, int]] = []
    pattern = re.compile(
        r"\b(?:(?:abstract)\s+)?(?:contract|library|interface)\s+"
        r"(?P<name>[A-Za-z_]\w*)[^;{]*\{"
    )
    for match in pattern.finditer(code):
        opening = code.find("{", match.start(), match.end())
        closing = find_matching(code, opening, "{", "}")
        if closing != -1:
            scopes.append((f"{match.group('name')}@{match.start()}", opening, closing))
    return scopes


def scope_for_offset(scopes: Sequence[tuple[str, int, int]], offset: int) -> str:
    containing = [scope for scope in scopes if scope[1] < offset < scope[2]]
    if not containing:
        return "<file>"
    return min(containing, key=lambda scope: scope[2] - scope[1])[0]


def inherited_scope_lookup(
    code: str, scopes: Sequence[tuple[str, int, int]]
) -> dict[str, tuple[str, ...]]:
    name_to_scope = {scope[0].rsplit("@", 1)[0]: scope[0] for scope in scopes}
    direct_bases: dict[str, tuple[str, ...]] = {}
    pattern = re.compile(
        r"\b(?:(?:abstract)\s+)?(?:contract|library|interface)\s+"
        r"(?P<name>[A-Za-z_]\w*)(?P<tail>[^;{]*)\{"
    )
    for match in pattern.finditer(code):
        scope = f"{match.group('name')}@{match.start()}"
        inheritance = re.search(r"\bis\b(?P<bases>.*)", match.group("tail"), re.S)
        if not inheritance:
            direct_bases[scope] = ()
            continue
        names: list[str] = []
        for item in split_top_level(inheritance.group("bases")):
            base = re.match(r"\s*([A-Za-z_]\w*)", item)
            if base:
                names.append(base.group(1))
        direct_bases[scope] = tuple(names)

    def resolve(scope: str, trail: frozenset[str]) -> tuple[str, ...]:
        if scope in trail:
            return ()
        resolved = [scope]
        for base_name in direct_bases.get(scope, ()):
            base_scope = name_to_scope.get(base_name)
            if base_scope:
                resolved.extend(resolve(base_scope, trail | {scope}))
        return tuple(dict.fromkeys(resolved))

    return {scope[0]: resolve(scope[0], frozenset()) for scope in scopes}


def extract_functions(code: str) -> list[FunctionBlock]:
    functions: list[FunctionBlock] = []
    scopes = contract_scopes(code)
    lookup = inherited_scope_lookup(code, scopes)
    for match in FUNCTION_RE.finditer(code):
        opening = code.find("(", match.start())
        closing = find_matching(code, opening, "(", ")")
        if closing == -1:
            continue
        cursor = closing + 1
        parens = brackets = 0
        body_open = -1
        while cursor < len(code):
            char = code[cursor]
            if char == "(":
                parens += 1
            elif char == ")":
                parens -= 1
            elif char == "[":
                brackets += 1
            elif char == "]":
                brackets -= 1
            elif parens == brackets == 0 and char == ";":
                break
            elif parens == brackets == 0 and char == "{":
                body_open = cursor
                break
            cursor += 1
        if body_open == -1:
            continue
        body_close = find_matching(code, body_open, "{", "}")
        if body_close == -1:
            continue
        params, param_types = parse_parameter_list(code[opening + 1 : closing])
        header = code[match.start() : body_open]
        scope = scope_for_offset(scopes, match.start())
        functions.append(
            FunctionBlock(
                scope=scope,
                lookup_scopes=lookup.get(scope, (scope,)),
                name=match.group("name"),
                start=match.start(),
                header_end=body_open,
                body_start=body_open + 1,
                end=body_close,
                header=header,
                body=code[body_open + 1 : body_close],
                params=params,
                param_types=param_types,
                return_names=parse_return_names(code[closing + 1 : body_open]),
            )
        )
    return functions


def mask_function_bodies(code: str, functions: Sequence[FunctionBlock]) -> str:
    chars = list(code)
    for function in functions:
        for index in range(function.start, function.end + 1):
            if chars[index] != "\n":
                chars[index] = " "
    return "".join(chars)


def parse_type_context(code: str, functions: Sequence[FunctionBlock]) -> TypeContext:
    erc_types: set[str] = {"ERC4626", "IERC4626"}
    struct_fields: dict[str, dict[str, str]] = {}
    known_blocks: set[str] = set()
    block_records: list[tuple[str, str, str, str]] = []

    for match in TYPE_BLOCK_RE.finditer(code):
        opening = code.find("{", match.start())
        closing = find_matching(code, opening, "{", "}")
        if closing == -1:
            continue
        name = match.group("name")
        kind = match.group("kind")
        body = code[opening + 1 : closing]
        header = match.group("header")
        known_blocks.add(name)
        block_records.append((kind, name, header, body))

    for kind, name, header, body in block_records:
        methods = set(re.findall(r"\bfunction\s+([A-Za-z_]\w*)\s*\(", body))
        erc_shape = "convertToAssets" in methods and bool(
            {"previewRedeem", "maxWithdraw", "redeem"} & methods
        )
        inherits_erc = any(base in erc_types or "erc4626" in base.lower() for base in re.findall(r"\b[A-Za-z_]\w*\b", header))
        if "erc4626" in name.lower() or erc_shape or inherits_erc:
            erc_types.add(name)
        if kind == "struct":
            fields: dict[str, str] = {}
            for declaration in DECLARATION_RE.finditer(body):
                field_type = normalize_type(declaration.group("type"))
                field_name = declaration.group("name")
                fields[field_name] = field_type
            struct_fields[name] = fields

    state_symbols: dict[str, str] = {}
    outside = mask_function_bodies(code, functions)
    for mapping in MAPPING_DECL_RE.finditer(outside):
        inside = mapping.group("inside")
        arrow = inside.rfind("=>")
        if arrow != -1:
            state_symbols[mapping.group("name")] = f"mapping=>{normalize_type(inside[arrow + 2:])}"
    acceptable_types = known_blocks | erc_types
    for declaration in DECLARATION_RE.finditer(outside):
        type_name = normalize_type(declaration.group("type"))
        if type_name in acceptable_types or type_name.endswith("[]"):
            state_symbols[declaration.group("name")] = type_name
    return TypeContext(frozenset(erc_types), struct_fields, state_symbols)


def local_symbols(function: FunctionBlock, types: TypeContext) -> dict[str, str]:
    symbols = dict(types.state_symbols)
    for name, type_name in zip(function.params, function.param_types):
        if not name.startswith("__unnamed_"):
            symbols[name] = type_name
    known = set(types.struct_fields) | set(types.erc_types)
    for declaration in DECLARATION_RE.finditer(function.body):
        type_name = normalize_type(declaration.group("type"))
        if type_name in known or type_name.endswith("[]") or "erc4626" in type_name.lower():
            symbols[declaration.group("name")] = type_name
    return symbols


def declaration_aliases(function: FunctionBlock, symbols: dict[str, str]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    pattern = re.compile(
        r"(?<![.\w])(?P<type>[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)?)"
        r"(?:\s+(?:storage|memory|calldata))*\s+(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<rhs>[^;]+);",
        re.S,
    )
    for match in pattern.finditer(function.body):
        name = match.group("name")
        if name in symbols:
            aliases[name] = match.group("rhs").strip()
    return aliases


def unwrap_mapping_or_array(type_name: str) -> str:
    if type_name.startswith("mapping=>"):
        return type_name.split("=>", 1)[1]
    if type_name.endswith("[]"):
        return type_name[:-2]
    return type_name


def infer_expression_type(expr: str, symbols: dict[str, str], types: TypeContext) -> str:
    value = strip_outer_parentheses(expr)
    cast = parse_plain_call(value)
    if cast and normalize_type(cast[0]) in set(types.erc_types) | set(types.struct_fields):
        return normalize_type(cast[0])
    root_match = re.match(r"\s*([A-Za-z_]\w*)", value)
    if not root_match:
        return ""
    current = symbols.get(root_match.group(1), "")
    if not current:
        return ""
    cursor = root_match.end()
    while cursor < len(value):
        if value[cursor].isspace():
            cursor += 1
            continue
        if value[cursor] == "[":
            closing = find_matching(value, cursor, "[", "]")
            if closing == -1:
                return ""
            current = unwrap_mapping_or_array(current)
            cursor = closing + 1
            continue
        if value[cursor] == ".":
            field_match = re.match(r"\.\s*([A-Za-z_]\w*)", value[cursor:])
            if not field_match:
                return ""
            field = field_match.group(1)
            current = types.struct_fields.get(normalize_type(current), {}).get(field, "")
            if not current:
                return ""
            cursor += field_match.end()
            continue
        break
    return normalize_type(current)


def canonical_receiver(expr: str, context: EvalContext, seen: frozenset[str] = frozenset()) -> str:
    value = re.sub(r"\s+", "", strip_outer_parentheses(expr))
    cast = parse_plain_call(value)
    if cast and normalize_type(cast[0]) in set(context.types.erc_types) | set(context.types.struct_fields):
        value = re.sub(r"\s+", "", strip_outer_parentheses(cast[1]))
    if IDENTIFIER_RE.fullmatch(value):
        if value in context.param_indexes:
            return f"@p{context.param_indexes[value]}"
        if value in context.aliases and value not in seen:
            return canonical_receiver(context.aliases[value], context, seen | {value})
    return value


def receiver_is_erc(expr: str, context: EvalContext) -> bool:
    inferred = infer_expression_type(expr, context.symbols, context.types)
    return inferred in context.types.erc_types or "erc4626" in inferred.lower()


def parse_member_call(expr: str) -> tuple[str, str, str] | None:
    value = strip_outer_parentheses(expr)
    parens = brackets = 0
    dots: list[int] = []
    for index, char in enumerate(value):
        if char == "(":
            parens += 1
        elif char == ")":
            parens -= 1
        elif char == "[":
            brackets += 1
        elif char == "]":
            brackets -= 1
        elif char == "." and parens == brackets == 0:
            dots.append(index)
    for dot in reversed(dots):
        method_match = re.match(r"\.\s*([A-Za-z_]\w*)\s*\(", value[dot:])
        if not method_match:
            continue
        opening = dot + method_match.end() - 1
        closing = find_matching(value, opening, "(", ")")
        if closing == len(value) - 1:
            return value[:dot].strip(), method_match.group(1), value[opening + 1 : closing]
    return None


def parse_plain_call(expr: str) -> tuple[str, str] | None:
    value = strip_outer_parentheses(expr)
    match = re.match(r"^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*\(", value)
    if not match:
        return None
    opening = value.find("(", match.start())
    closing = find_matching(value, opening, "(", ")")
    if closing != len(value) - 1:
        return None
    return match.group(1), value[opening + 1 : closing]


def top_level_ternary(expr: str) -> tuple[str, str, str] | None:
    parens = brackets = 0
    question = -1
    nested = 0
    for index, char in enumerate(expr):
        if char == "(":
            parens += 1
        elif char == ")":
            parens -= 1
        elif char == "[":
            brackets += 1
        elif char == "]":
            brackets -= 1
        elif parens == brackets == 0 and char == "?":
            if question == -1:
                question = index
            nested += 1
        elif parens == brackets == 0 and char == ":" and question != -1:
            nested -= 1
            if nested == 0:
                return expr[:question], expr[question + 1 : index], expr[index + 1 :]
    return None


def top_level_binary(expr: str) -> tuple[str, str, str] | None:
    for symbols in (("+", "-"), ("*", "/")):
        parens = brackets = 0
        for index in range(len(expr) - 1, -1, -1):
            char = expr[index]
            if char == ")":
                parens += 1
            elif char == "(":
                parens -= 1
            elif char == "]":
                brackets += 1
            elif char == "[":
                brackets -= 1
            elif parens == brackets == 0 and char in symbols:
                if index == 0 or expr[index - 1] in "+-*/?:<>=!&|":
                    continue
                return expr[:index], char, expr[index + 1 :]
    return None


def dependency_tokens(terms: Iterable[Term]) -> set[str]:
    dependencies: set[str] = set()
    for term in terms:
        if term.kind == "held":
            dependencies.add(f"H:{term.receiver}")
        elif term.kind == "param":
            dependencies.add(f"P:{term.receiver}")
        elif term.kind == "literal":
            dependencies.add("L")
        elif term.kind in {"unresolved", "unresolved_call"}:
            dependencies.add("U")
        elif term.kind in {"gross", "safe"}:
            dependencies.update(term.deps)
    return dependencies


def held_receivers(terms: Iterable[Term]) -> set[str]:
    return {term.receiver for term in terms if term.kind == "held"}


def vulnerable_gross(term: Term) -> bool:
    return term.kind == "gross" and f"H:{term.receiver}" in term.deps


def bound_gross(terms: set[Term], offset: int, evidence: str) -> set[Term]:
    bounds = {term.receiver for term in terms if term.kind == "bound"}
    vulnerable = {term.receiver for term in terms if vulnerable_gross(term)}
    covered = bounds & vulnerable
    if not covered:
        return terms
    result = {term for term in terms if not (term.kind == "gross" and term.receiver in covered)}
    for receiver in sorted(covered):
        result.add(Term("safe", receiver, (f"H:{receiver}",), offset, evidence))
    return result


def combine_arithmetic(left: set[Term], binary_op: str, right: set[Term], offset: int, evidence: str) -> set[Term]:
    result = set(left) | set(right)
    left_held = held_receivers(left)
    right_held = held_receivers(right)
    left_asset_rates = {term.receiver for term in left if term.kind == "asset_rate"}
    right_asset_rates = {term.receiver for term in right if term.kind == "asset_rate"}
    right_share_rates = {term.receiver for term in right if term.kind == "share_rate"}
    if binary_op == "*":
        for receiver in (left_held & right_asset_rates) | (right_held & left_asset_rates):
            result.add(Term("gross", receiver, (f"H:{receiver}",), offset, evidence))
    if binary_op == "/":
        for receiver in left_held & right_share_rates:
            result.add(Term("gross", receiver, (f"H:{receiver}",), offset, evidence))
    return result


def substitute_summary(
    summary: frozenset[Term],
    arguments: list[str],
    argument_values: list[set[Term]],
    context: EvalContext,
    offset: int,
    evidence: str,
) -> set[Term]:
    result: set[Term] = set()
    for term in summary:
        receiver = term.receiver
        receiver_match = re.fullmatch(r"@p(\d+)", receiver)
        if receiver_match:
            index = int(receiver_match.group(1))
            receiver = canonical_receiver(arguments[index], context) if index < len(arguments) else ""
        dependencies: set[str] = set()
        for dependency in term.deps:
            parameter = re.fullmatch(r"P:(\d+)", dependency)
            if parameter:
                index = int(parameter.group(1))
                if index < len(argument_values):
                    dependencies.update(dependency_tokens(argument_values[index]))
                else:
                    dependencies.add("U")
            elif dependency.startswith("H:@p"):
                index = int(dependency[4:])
                if index < len(arguments):
                    dependencies.add(f"H:{canonical_receiver(arguments[index], context)}")
                else:
                    dependencies.add("U")
            else:
                dependencies.add(dependency)
        result.add(
            Term(
                term.kind,
                receiver,
                tuple(sorted(dependencies)),
                term.offset if term.offset >= 0 else offset,
                compact(f"{evidence} -> {term.evidence or term.kind}"),
            )
        )
    return result


def evaluate_expression(expr: str, context: EvalContext, env: dict[str, set[Term]], offset: int) -> set[Term]:
    value = strip_outer_parentheses(expr)
    evidence = compact(value)
    if not value:
        return set()

    ternary = top_level_ternary(value)
    if ternary:
        _condition, when_true, when_false = ternary
        terms = evaluate_expression(when_true, context, env, offset) | evaluate_expression(
            when_false, context, env, offset
        )
        return bound_gross(terms, offset, evidence)

    binary = top_level_binary(value)
    if binary:
        left_text, binary_op, right_text = binary
        left = evaluate_expression(left_text, context, env, offset)
        right = evaluate_expression(right_text, context, env, offset + value.find(right_text))
        return combine_arithmetic(left, binary_op, right, offset, evidence)

    member = parse_member_call(value)
    if member:
        receiver_text, method, arguments_text = member
        arguments = split_top_level(arguments_text)
        argument_values = [evaluate_expression(argument, context, env, offset) for argument in arguments]
        receiver = canonical_receiver(receiver_text, context)
        method_lower = method.lower()
        flattened = set().union(*argument_values) if argument_values else set()
        known_erc = receiver_is_erc(receiver_text, context)
        if method_lower == "balanceof":
            owner = re.sub(r"\s+", "", arguments[0]).lower() if arguments else ""
            if owner in {"this", "address(this)"}:
                return {Term("held", receiver, (), offset, evidence)}
            return {Term("unresolved", receiver, (), offset, evidence)}
        if method_lower == "converttoshares":
            if flattened and all(term.kind == "literal" for term in flattened):
                return {Term("share_rate", receiver, (), offset, evidence)}
            return {Term("unresolved", receiver, tuple(sorted(dependency_tokens(flattened))), offset, evidence)}
        if method_lower == "converttoassets":
            dependencies = dependency_tokens(flattened)
            if dependencies == {"L"}:
                return {Term("asset_rate", receiver, (), offset, evidence)}
            receiver_established = known_erc or f"H:{receiver}" in dependencies or receiver.startswith("@p")
            if dependencies and receiver_established:
                return {Term("gross", receiver, tuple(sorted(dependencies)), offset, evidence)}
            return {Term("unresolved", receiver, tuple(sorted(dependencies or {"U"})), offset, evidence)}
        if method_lower == "previewredeem":
            dependencies = dependency_tokens(flattened)
            if dependencies:
                return {Term("safe", receiver, tuple(sorted(dependencies)), offset, evidence)}
            return {Term("unresolved", receiver, ("U",), offset, evidence)}
        if method_lower == "maxwithdraw":
            return {Term("bound", receiver, (), offset, evidence)}
        if method_lower in {"min", "minimum"}:
            return bound_gross(flattened, offset, evidence)
        return flattened

    call = parse_plain_call(value)
    if call:
        callee, arguments_text = call
        arguments = split_top_level(arguments_text)
        argument_values = [evaluate_expression(argument, context, env, offset) for argument in arguments]
        flattened = set().union(*argument_values) if argument_values else set()
        short_name = callee.split(".")[-1]
        if short_name.lower() in {"min", "minimum"}:
            return bound_gross(flattened, offset, evidence)
        if short_name in {"address", "uint", "uint256", "int", "int256"}:
            return flattened
        candidates: list[FunctionBlock] = []
        summary: frozenset[Term] | None = None
        for scope in context.function.lookup_scopes:
            key = (scope, short_name, len(arguments))
            candidates = context.functions_by_key.get(key, [])
            if candidates:
                summary = context.summaries.get(key)
                break
        if summary is not None and len(candidates) == 1:
            return substitute_summary(summary, arguments, argument_values, context, offset, evidence)
        semantic_helper = any(
            marker in short_name.lower()
            for marker in ("value", "asset", "nav", "worth", "redeem", "withdraw", "convert", "share")
        )
        if METHOD_MENTION_RE.search(value) or UNRESOLVED_CALL_RE.search(short_name) or semantic_helper:
            return flattened | {Term("unresolved_call", short_name, (), offset, evidence)}
        return flattened

    normalized = re.sub(r"\s+", "", value)
    if normalized in env:
        return set(env[normalized])
    if IDENTIFIER_RE.fullmatch(normalized):
        terms = set(env.get(normalized, set()))
        prefix = normalized + "."
        for name, field_terms in env.items():
            if name.startswith(prefix):
                terms.update(field_terms)
        if terms:
            return terms
        if normalized in context.param_indexes:
            return {Term("param", str(context.param_indexes[normalized]), (), offset, normalized)}
        return set()
    if NUMBER_RE.fullmatch(normalized):
        return {Term("literal", "", (), offset, normalized)}

    # Recover interesting nested calls inside tuple/cast-like expressions without
    # treating mere lexical mentions as findings.
    recovered: set[Term] = set()
    for part in split_top_level(value):
        if part != value:
            recovered.update(evaluate_expression(part, context, env, offset))
    return recovered


def function_events(function: FunctionBlock) -> list[tuple[int, str, re.Match[str]]]:
    events: list[tuple[int, str, re.Match[str]]] = []
    for match in ASSIGNMENT_RE.finditer(function.body):
        events.append((match.start(), "assign", match))
    for match in RETURN_RE.finditer(function.body):
        events.append((match.start(), "return", match))
    return sorted(events, key=lambda event: (event[0], 0 if event[1] == "assign" else 1))


def analyze_function(
    function: FunctionBlock,
    types: TypeContext,
    summaries: dict[tuple[str, str, int], frozenset[Term]],
    functions_by_key: dict[tuple[str, str, int], list[FunctionBlock]],
) -> frozenset[Term]:
    symbols = local_symbols(function, types)
    aliases = declaration_aliases(function, symbols)
    param_indexes = {name: index for index, name in enumerate(function.params) if not name.startswith("__unnamed_")}
    context = EvalContext(function, symbols, aliases, param_indexes, types, summaries, functions_by_key)
    env: dict[str, set[Term]] = {
        name: {Term("param", str(index), (), function.start, name)}
        for index, name in enumerate(function.params)
        if not name.startswith("__unnamed_")
    }
    returned: set[Term] = set()
    for _position, event_type, match in function_events(function):
        if event_type == "assign":
            lhs = re.sub(r"\s+", "", match.group("lhs"))
            rhs_offset = function.body_start + match.start("rhs")
            terms = evaluate_expression(match.group("rhs"), context, env, rhs_offset)
            if match.group("op") == "+=":
                env.setdefault(lhs, set()).update(terms)
            else:
                env[lhs] = terms
        else:
            expr_offset = function.body_start + match.start("expr")
            returned.update(evaluate_expression(match.group("expr"), context, env, expr_offset))
    for name in function.return_names:
        returned.update(evaluate_expression(name, context, env, function.body_start))
    return frozenset(returned)


def build_summaries(
    functions: Sequence[FunctionBlock], types: TypeContext
) -> tuple[
    dict[tuple[str, str, int], frozenset[Term]],
    dict[tuple[str, str, int], list[FunctionBlock]],
]:
    functions_by_key: dict[tuple[str, str, int], list[FunctionBlock]] = {}
    for function in functions:
        functions_by_key.setdefault((function.scope, function.name, function.arity), []).append(function)
    summaries: dict[tuple[str, str, int], frozenset[Term]] = {}
    for _round in range(max(3, min(12, len(functions) + 1))):
        changed = False
        next_summaries = dict(summaries)
        for key, candidates in functions_by_key.items():
            if len(candidates) != 1:
                continue
            summary = analyze_function(candidates[0], types, summaries, functions_by_key)
            if next_summaries.get(key) != summary:
                next_summaries[key] = summary
                changed = True
        summaries = next_summaries
        if not changed:
            break
    return summaries, functions_by_key


def function_is_reporting_surface(function: FunctionBlock, terms: frozenset[Term]) -> bool:
    public_view = function_is_public_view(function)
    normalized_name = re.sub(r"[^a-z0-9]", "", function.name.lower())
    name_signal = (
        normalized_name in {"nav", "aum", "tvl", "value", "realassets", "totalassets", "totalvalue"}
        or any(token in normalized_name for token in ("assetvalue", "managedassets", "netasset", "positionvalue", "portfoliovalue", "worth"))
    )
    structural_value = any(term.kind in {"gross", "safe", "bound", "asset_rate", "share_rate"} for term in terms)
    return (public_view and structural_value) or name_signal


def function_is_public_view(function: FunctionBlock) -> bool:
    header_words = set(re.findall(r"\b[A-Za-z_]\w*\b", function.header))
    return bool({"public", "external"} & header_words) and bool({"view", "pure"} & header_words)


def make_finding(path: Path, source: str, function: FunctionBlock, term: Term) -> dict[str, object]:
    line = line_for(source, term.offset if term.offset >= 0 else function.start)
    return {
        "id": f"{RULE_ID}:{path}:{line}",
        "rule_id": RULE_ID,
        "status": "FINDING",
        "severity": SEVERITY,
        "file": str(path),
        "line": line,
        "function": function.name,
        "message": (
            f"{ASSESSMENT}: an externally reported realizable-value path values this contract's "
            "ERC-4626 shares with gross conversion math instead of fee-aware previewRedeem or a "
            "maxWithdraw-bounded result"
        ),
        "evidence": term.evidence,
        "triage": (
            "Trace the actual redemption path and withdrawal fees. This is safe when the underlying "
            "vault is known fee-free and that invariant is documented and enforced."
        ),
    }


def make_unknown(path: Path, source: str, function: FunctionBlock, term: Term, reason: str) -> dict[str, object]:
    line = line_for(source, term.offset if term.offset >= 0 else function.start)
    return {
        "id": f"{RULE_ID}-UNKNOWN:{path}:{line}",
        "rule_id": RULE_ID,
        "status": "UNKNOWN",
        "severity": None,
        "file": str(path),
        "line": line,
        "function": function.name,
        "message": f"{ASSESSMENT}: {reason}; manual resolution is required",
        "evidence": term.evidence,
    }


def collapse_findings(
    candidates: Sequence[tuple[dict[str, object], bool, int]],
) -> list[dict[str, object]]:
    grouped: dict[tuple[object, object, object, int], dict[str, object]] = {}
    public_callers: dict[tuple[object, object, object, int], set[str]] = {}
    reporters: dict[tuple[object, object, object, int], set[str]] = {}

    for finding, is_public_caller, expression_offset in candidates:
        key = (
            finding.get("rule_id"),
            finding.get("file"),
            finding.get("line"),
            expression_offset,
        )
        grouped.setdefault(key, finding)
        reporter = finding.get("function")
        if isinstance(reporter, str):
            reporters.setdefault(key, set()).add(reporter)
            if is_public_caller:
                public_callers.setdefault(key, set()).add(reporter)

    collapsed: list[dict[str, object]] = []
    for key, finding in grouped.items():
        callers = public_callers.get(key) or reporters.get(key, set())
        finding["callers"] = sorted(callers)
        collapsed.append(finding)
    return collapsed


def scan_file(path: Path) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    source = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(source)
    functions = extract_functions(code)
    types = parse_type_context(code, functions)
    summaries, functions_by_key = build_summaries(functions, types)
    finding_candidates: list[tuple[dict[str, object], bool, int]] = []
    unknowns: list[dict[str, object]] = []

    for function in functions:
        key = (function.scope, function.name, function.arity)
        terms = summaries.get(key, frozenset())
        if len(functions_by_key.get(key, [])) != 1:
            continue
        if not function_is_reporting_surface(function, terms):
            continue
        vulnerable = sorted(
            (term for term in terms if vulnerable_gross(term)),
            key=lambda term: (term.offset, term.receiver, term.evidence),
        )
        for term in vulnerable:
            finding_candidates.append(
                (
                    make_finding(path, source, function, term),
                    function_is_public_view(function),
                    term.offset,
                )
            )
        if vulnerable:
            continue
        unresolved = sorted(
            (term for term in terms if term.kind in {"unresolved", "unresolved_call"}),
            key=lambda term: (term.offset, term.receiver, term.evidence),
        )
        gross_mismatch = sorted(
            (term for term in terms if term.kind == "gross" and not vulnerable_gross(term)),
            key=lambda term: (term.offset, term.receiver, term.evidence),
        )
        if unresolved:
            unknowns.append(
                make_unknown(
                    path,
                    source,
                    function,
                    unresolved[0],
                    "the underlying ERC-4626 conversion or redemption helper cannot be resolved lexically",
                )
            )
        elif gross_mismatch and any(dep.startswith("H:") or dep == "U" for dep in gross_mismatch[0].deps):
            unknowns.append(
                make_unknown(
                    path,
                    source,
                    function,
                    gross_mismatch[0],
                    "the share-balance source cannot be tied lexically to the same underlying vault",
                )
            )
    return collapse_findings(finding_candidates), unknowns


def solidity_files(paths: Sequence[str]) -> tuple[list[Path], list[dict[str, str]]]:
    files: set[Path] = set()
    errors: list[dict[str, str]] = []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            errors.append({"file": str(path), "error": "input path does not exist"})
        elif path.is_file():
            if path.suffix.lower() == ".sol":
                files.add(path.resolve())
            else:
                errors.append({"file": str(path), "error": "input file is not Solidity (.sol)"})
        elif path.is_dir():
            scannable = 0
            for candidate in path.rglob("*.sol"):
                relative_parts = candidate.relative_to(path).parts
                if any(part in EXCLUDED_DIRS for part in relative_parts):
                    continue
                files.add(candidate.resolve())
                scannable += 1
            if scannable == 0:
                errors.append(
                    {
                        "status": "ERROR",
                        "code": "NO_FILES_SCANNED",
                        "file": str(path),
                        "error": (
                            "directory input yielded no scannable Solidity files; "
                            "check the scan root and nested directory exclusions"
                        ),
                    }
                )
    return sorted(files, key=lambda item: str(item)), errors


def run(paths: Sequence[str]) -> dict[str, object]:
    files, errors = solidity_files(paths)
    findings: list[dict[str, object]] = []
    unknowns: list[dict[str, object]] = []
    for path in files:
        try:
            file_findings, file_unknowns = scan_file(path)
            findings.extend(file_findings)
            unknowns.extend(file_unknowns)
        except (OSError, UnicodeError) as error:
            errors.append({"file": str(path), "error": str(error)})
    if errors:
        status = "SCAN_ERROR"
    elif findings:
        status = "FINDINGS_PRESENT"
    elif unknowns:
        status = "UNKNOWN_ONLY"
    else:
        status = "CLEAN"
    return {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "status": status,
        "assessment": ASSESSMENT,
        "rule": {"id": RULE_ID, "severity": SEVERITY},
        "findings": findings,
        "unknowns": unknowns,
        "errors": errors,
        "summary": {
            "files_scanned": len(files),
            "finding_count": len(findings),
            "unknown_count": len(unknowns),
            "error_count": len(errors),
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only lexical screen for ERC-4626 redemption-view mismatches (not proof)."
    )
    parser.add_argument("paths", nargs="+", help="Solidity file or directory to scan")
    parser.add_argument("--compact", action="store_true", help="emit compact JSON")
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="return nonzero when findings or scan errors are reported",
    )
    arguments = parser.parse_args(argv)
    result = run(arguments.paths)
    for typed_path in arguments.paths:
        result = display_paths(result, Path(typed_path).expanduser().resolve(), typed_path)
    json.dump(result, sys.stdout, indent=None if arguments.compact else 2, sort_keys=True)
    sys.stdout.write("\n")
    if not arguments.enforce:
        return 0
    if result["summary"]["error_count"]:
        return 1
    if result["summary"]["finding_count"]:
        return 2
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
