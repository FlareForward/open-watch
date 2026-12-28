#!/usr/bin/env python3
"""Read-only structural detector for aggregate-counter multiset equality bugs."""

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
from dataclasses import dataclass
from pathlib import Path
from typing import Any


DETECTOR = "aggregate-counter-multiset-equality-audit"
VULN_CLASS = "AGGREGATE-COUNTER-AS-MULTISET-EQUALITY"
COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
FUNC_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
TYPE_WORDS = {
    "uint",
    "uint8",
    "uint16",
    "uint32",
    "uint64",
    "uint96",
    "uint128",
    "uint256",
    "int",
    "int8",
    "int16",
    "int32",
    "int64",
    "int96",
    "int128",
    "int256",
    "bool",
    "address",
    "bytes",
    "bytes4",
    "bytes8",
    "bytes16",
    "bytes20",
    "bytes32",
    "memory",
    "calldata",
    "storage",
}
EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    "out",
    "cache",
    "artifacts",
    "broadcast",
    "coverage",
    "lib",
}
# NOTE: this filter is applied ONLY to files already known to end in .sol (see
# is_scannable_path), so lock/checksum artifacts can never reach it. A bare
# "manifest" token was therefore excluding nothing it was meant to exclude while
# silently dropping ordinary Solidity contracts named *Manifest*.sol from the
# scan -- a false-NEGATIVE that reports "clean" on a file that was never read.
# Keep only tokens that cannot plausibly name a real Solidity contract.
EXCLUDED_FILE_RE = re.compile(
    r"(?:lockfile|package-lock|yarn-lock|hash[-_]?manifest|checksums?|hashes?)",
    re.I,
)
VALUE_CALL_RE = re.compile(
    r"\b(?:_?mint[A-Za-z0-9_]*|safeMint|_?issue[A-Za-z0-9_]*|credit[A-Za-z0-9_]*|"
    r"grant[A-Za-z0-9_]*|release[A-Za-z0-9_]*|pay[A-Za-z0-9_]*)\s*\(",
    re.I,
)
ASSET_TRANSFER_RE = re.compile(r"\b(?:safeTransfer|transfer)\s*\(", re.I)
# Two alternatives, deliberately ordered structural-first. The original
# vocabulary list is name-keyed, which Rule 11 forbids: a credit sink written as
# `receiptBalance[msg.sender] += amount` was missed purely because the mapping
# was not named one of the listed words, downgrading a genuine finding
# HIGH -> MEDIUM (and therefore letting it pass an --enforce CI gate).
# The first alternative keys on `msg.sender` -- a language keyword, not a name --
# indexing any mapping that is then incremented. The vocabulary list is retained
# as a superset so existing detections cannot regress.
BALANCE_INCREMENT_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*\s*\[[^\]]*\bmsg\.sender\b[^\]]*\]\s*(?:\+=|=\s*[^;{}]*\+)"
    r"|"
    r"\b(?:balances?|credits?|ledger|ledgers|claims?|entitlements?|positions?|accounts?)"
    r"\s*\[[^\]]+\]\s*(?:\+=|=\s*[^;{}]*\+)",
    re.I | re.S,
)


@dataclass(frozen=True)
class FunctionBlock:
    name: str
    start: int
    body_start: int
    end: int
    source: str
    body: str


@dataclass(frozen=True)
class LoopBlock:
    start: int
    end: int
    rel_start: int
    rel_end: int
    text: str
    header: str
    body: str
    indices: frozenset[str]
    sources: frozenset[str]


@dataclass(frozen=True)
class Mutation:
    var: str
    direction: int
    amount: str
    loop: LoopBlock
    offset: int


@dataclass(frozen=True)
class Validation:
    kind: str
    condition: str
    offset: int
    failure_condition: bool


@dataclass(frozen=True)
class Candidate:
    mode: str
    vars: tuple[str, ...]
    loops: tuple[LoopBlock, ...]
    validation: Validation


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def compact(text: str, limit: int = 420) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def normalize_source(source: str) -> str:
    return re.sub(r"\s+", "", source)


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


def extract_functions(code: str) -> list[FunctionBlock]:
    functions: list[FunctionBlock] = []
    for match in FUNC_RE.finditer(code):
        brace = code.find("{", match.end())
        semicolon = code.find(";", match.end())
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue
        end = find_matching_pair(code, brace, "{", "}")
        if end == -1:
            continue
        functions.append(
            FunctionBlock(
                name=match.group("name"),
                start=match.start(),
                body_start=brace + 1,
                end=end,
                source=code[match.start() : end + 1],
                body=code[brace + 1 : end],
            )
        )
    return functions


def split_top_level_semicolons(header: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    for index, char in enumerate(header):
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char == ";" and depth == 0:
            parts.append(header[start:index])
            start = index + 1
    parts.append(header[start:])
    return parts


def extract_indices(header: str) -> frozenset[str]:
    indices: set[str] = set()
    parts = split_top_level_semicolons(header)
    initializer = parts[0] if parts else header
    increment = parts[2] if len(parts) > 2 else ""

    for match in re.finditer(
        r"(?:\b(?:u?int(?:8|16|32|64|96|128|256)?|uint|int|var)\s+)?"
        r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=",
        initializer,
    ):
        name = match.group(1)
        if name not in TYPE_WORDS:
            indices.add(name)

    for match in re.finditer(r"(?:\+\+|--)\s*([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*)\s*(?:\+\+|--)", increment):
        name = match.group(1) or match.group(2)
        if name:
            indices.add(name)

    return frozenset(indices)


def source_patterns_from_text(text: str) -> set[str]:
    sources: set[str] = set()
    for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*\.\s*length\b", text):
        sources.add(normalize_source(match.group(1)))
    return sources


def source_patterns_from_indices(text: str, indices: frozenset[str]) -> set[str]:
    sources: set[str] = set()
    for index_name in indices:
        pattern = re.compile(
            rf"\b([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)"
            rf"\s*\[\s*{re.escape(index_name)}\s*\]"
        )
        for match in pattern.finditer(text):
            sources.add(normalize_source(match.group(1)))
    return sources


def extract_loop_blocks(function: FunctionBlock) -> list[LoopBlock]:
    loops: list[LoopBlock] = []
    for match in re.finditer(r"\bfor\s*\(", function.body):
        paren_open = function.body.find("(", match.start())
        paren_close = find_matching_pair(function.body, paren_open, "(", ")")
        if paren_close == -1:
            continue
        header = function.body[paren_open + 1 : paren_close]
        cursor = paren_close + 1
        while cursor < len(function.body) and function.body[cursor].isspace():
            cursor += 1
        if cursor < len(function.body) and function.body[cursor] == "{":
            body_end = find_matching_pair(function.body, cursor, "{", "}")
            if body_end == -1:
                continue
            rel_end = body_end + 1
            loop_body = function.body[cursor + 1 : body_end]
        else:
            semicolon = function.body.find(";", cursor)
            if semicolon == -1:
                continue
            rel_end = semicolon + 1
            loop_body = function.body[cursor:rel_end]
        text = function.body[match.start() : rel_end]
        indices = extract_indices(header)
        sources = source_patterns_from_text(header) | source_patterns_from_indices(text, indices)
        loops.append(
            LoopBlock(
                start=function.body_start + match.start(),
                end=function.body_start + rel_end,
                rel_start=match.start(),
                rel_end=rel_end,
                text=text,
                header=header,
                body=loop_body,
                indices=indices,
                sources=frozenset(sources),
            )
        )
    return loops


def strip_outer_parens(expr: str) -> str:
    expr = expr.strip()
    changed = True
    while changed and expr.startswith("(") and expr.endswith(")"):
        changed = False
        close = find_matching_pair(expr, 0, "(", ")")
        if close == len(expr) - 1:
            expr = expr[1:-1].strip()
            changed = True
    return expr


def collection_value_aliases(loop: LoopBlock) -> set[str]:
    aliases: set[str] = set()
    if not loop.sources:
        return aliases
    source_alt = "|".join(re.escape(source).replace(r"\.", r"\s*\.\s*") for source in sorted(loop.sources, key=len, reverse=True))
    if not source_alt:
        return aliases
    index_alt = "|".join(re.escape(index) for index in sorted(loop.indices))
    if not index_alt:
        return aliases
    assignment_re = re.compile(
        rf"\b(?:[A-Za-z_][A-Za-z0-9_]*(?:\s+(?:memory|calldata|storage))?\s+)?"
        rf"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:{source_alt})\s*\[\s*(?:{index_alt})\s*\]\s*;",
        re.S,
    )
    for match in assignment_re.finditer(loop.text):
        name = match.group(1)
        if name not in TYPE_WORDS:
            aliases.add(name)
    return aliases


def expression_reads_loop_collection(expr: str, loop: LoopBlock) -> bool:
    for source in loop.sources:
        source_pattern = re.escape(source).replace(r"\.", r"\s*\.\s*")
        if re.search(rf"\b{source_pattern}\s*\[", expr):
            return True
    for alias in collection_value_aliases(loop):
        if re.search(rf"\b{re.escape(alias)}\b", expr):
            return True
    return False


def is_occurrence_amount(expr: str, loop: LoopBlock) -> bool:
    expr = strip_outer_parens(expr)
    if expression_reads_loop_collection(expr, loop):
        return False
    if re.fullmatch(r"(?:u?int(?:8|16|32|64|96|128|256)?\s*\(\s*)?1\s*\)?", expr):
        return True
    if re.fullmatch(r"[0-9]+", expr):
        return True
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", expr) and expr not in loop.indices and expr not in TYPE_WORDS:
        return True
    return False


def mutation_offset(loop: LoopBlock, relative: int) -> int:
    return loop.start + relative


def extract_mutations(loop: LoopBlock) -> list[Mutation]:
    mutations: list[Mutation] = []
    seen: set[tuple[str, int, int]] = set()

    def add(var: str, direction: int, amount: str, relative: int) -> None:
        if var in loop.indices or var in TYPE_WORDS:
            return
        key = (var, direction, relative)
        if key in seen:
            return
        seen.add(key)
        mutations.append(Mutation(var=var, direction=direction, amount=amount, loop=loop, offset=mutation_offset(loop, relative)))

    for match in re.finditer(r"(?<![\]\.A-Za-z0-9_])\+\+\s*([A-Za-z_][A-Za-z0-9_]*)", loop.text):
        add(match.group(1), 1, "1", match.start())
    for match in re.finditer(r"(?<![\]\.A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*\+\+", loop.text):
        add(match.group(1), 1, "1", match.start())
    for match in re.finditer(r"(?<![\]\.A-Za-z0-9_])--\s*([A-Za-z_][A-Za-z0-9_]*)", loop.text):
        add(match.group(1), -1, "1", match.start())
    for match in re.finditer(r"(?<![\]\.A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*--", loop.text):
        add(match.group(1), -1, "1", match.start())

    assign_re = re.compile(r"(?<![\]\.A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*([+\-]=)\s*([^;{}]+);", re.S)
    for match in assign_re.finditer(loop.text):
        var = match.group(1)
        direction = 1 if match.group(2) == "+=" else -1
        amount = match.group(3).strip()
        if is_occurrence_amount(amount, loop):
            add(var, direction, amount, match.start())

    plus_assign_re = re.compile(
        r"(?<![\]\.A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
        r"(?:\1\s*\+\s*([^;{}]+)|([^;{}]+)\s*\+\s*\1)\s*;",
        re.S,
    )
    for match in plus_assign_re.finditer(loop.text):
        amount = (match.group(2) or match.group(3) or "").strip()
        if is_occurrence_amount(amount, loop):
            add(match.group(1), 1, amount, match.start())

    minus_assign_re = re.compile(
        r"(?<![\]\.A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\1\s*-\s*([^;{}]+);",
        re.S,
    )
    for match in minus_assign_re.finditer(loop.text):
        amount = match.group(2).strip()
        if is_occurrence_amount(amount, loop):
            add(match.group(1), -1, amount, match.start())

    return mutations


def extract_call_conditions(function: FunctionBlock, call_name: str) -> list[Validation]:
    validations: list[Validation] = []
    call_re = re.compile(rf"\b{re.escape(call_name)}\s*\(")
    for match in call_re.finditer(function.body):
        open_index = function.body.find("(", match.start())
        close_index = find_matching_pair(function.body, open_index, "(", ")")
        if close_index == -1:
            continue
        args = function.body[open_index + 1 : close_index]
        condition = args.split(",", 1)[0]
        validations.append(
            Validation(
                kind=call_name,
                condition=condition,
                offset=function.body_start + match.start(),
                failure_condition=False,
            )
        )
    return validations


def extract_revert_validations(function: FunctionBlock) -> list[Validation]:
    validations: list[Validation] = []
    for match in re.finditer(r"\bif\s*\(", function.body):
        open_index = function.body.find("(", match.start())
        close_index = find_matching_pair(function.body, open_index, "(", ")")
        if close_index == -1:
            continue
        tail = function.body[close_index + 1 : close_index + 160]
        if re.match(r"\s*(?:\{\s*)?revert\b", tail):
            validations.append(
                Validation(
                    kind="revert",
                    condition=function.body[open_index + 1 : close_index],
                    offset=function.body_start + match.start(),
                    failure_condition=True,
                )
            )
    return validations


def extract_validations(function: FunctionBlock) -> list[Validation]:
    return extract_call_conditions(function, "require") + extract_call_conditions(function, "assert") + extract_revert_validations(function)


def has_word(text: str, name: str) -> bool:
    return bool(re.search(rf"\b{re.escape(name)}\b", text))


def scalar_condition_matches(condition: str, left: str, right: str | None, failure_condition: bool) -> bool:
    compacted = re.sub(r"\s+", "", condition)
    if "[" in compacted or "]" in compacted or ".length" in compacted:
        return False
    left_re = re.escape(left)
    if right is not None:
        right_re = re.escape(right)
        op = r"!=" if failure_condition else r"=="
        return bool(
            re.search(rf"(?:^|[(&|!]){left_re}{op}{right_re}(?:$|[)&|])", compacted)
            or re.search(rf"(?:^|[(&|!]){right_re}{op}{left_re}(?:$|[)&|])", compacted)
        )

    if not has_word(condition, left):
        return False
    op = r"!=" if failure_condition else r"=="
    zero_patterns = [
        rf"(?:^|[(&|!]){left_re}{op}0(?:$|[)&|])",
        rf"(?:^|[(&|!])0{op}{left_re}(?:$|[)&|])",
    ]
    if any(re.search(pattern, compacted) for pattern in zero_patterns):
        return True
    if not failure_condition and re.search(rf"(?:^|[(&|!]){left_re}==[A-Za-z_][A-Za-z0-9_]*(?:$|[)&|])", compacted):
        return True
    if failure_condition and re.search(rf"(?:^|[(&|!]){left_re}!=[A-Za-z_][A-Za-z0-9_]*(?:$|[)&|])", compacted):
        return True
    return False


def find_validation_after(function: FunctionBlock, var: str, cutoff: int, other: str | None = None) -> Validation | None:
    for validation in sorted(extract_validations(function), key=lambda item: item.offset):
        if validation.offset <= cutoff:
            continue
        if scalar_condition_matches(validation.condition, var, other, validation.failure_condition):
            return validation
    return None


def distinct_sources(loops: tuple[LoopBlock, ...]) -> set[str]:
    sources: set[str] = set()
    for loop in loops:
        sources.update(loop.sources)
    return sources


def element_reference_regexes(loops: list[LoopBlock]) -> list[str]:
    refs: list[str] = []
    for loop in loops:
        for source in loop.sources:
            source_pattern = re.escape(source).replace(r"\.", r"\s*\.\s*")
            if loop.indices:
                index_alt = "|".join(re.escape(index) for index in sorted(loop.indices))
                refs.append(rf"{source_pattern}\s*\[\s*(?:{index_alt})\s*\]")
            refs.append(rf"{source_pattern}\s*\[[^\]]+\]")
        for alias in collection_value_aliases(loop):
            refs.append(rf"\b{re.escape(alias)}\b")
    return refs


def has_keyed_element_assignment(function: FunctionBlock, loops: list[LoopBlock]) -> bool:
    refs = element_reference_regexes(loops)
    for ref in refs:
        keyed = rf"\b[A-Za-z_][A-Za-z0-9_]*\s*\[\s*(?:{ref})\s*\]\s*(?:\+\+|--|\+=|-=|=)"
        if re.search(keyed, function.body, re.S):
            return True
    return False


def has_seen_guard(function: FunctionBlock, loops: list[LoopBlock]) -> bool:
    refs = element_reference_regexes(loops)
    for ref in refs:
        guard_re = rf"\brequire\s*\(\s*!?\s*[A-Za-z_][A-Za-z0-9_]*\s*\[\s*(?:{ref})\s*\]"
        assign_re = rf"\b[A-Za-z_][A-Za-z0-9_]*\s*\[\s*(?:{ref})\s*\]\s*=\s*(?:true|false)"
        if re.search(guard_re, function.body, re.S) and re.search(assign_re, function.body, re.S):
            return True
    return False


def strict_ordered_sources(function: FunctionBlock, loops: list[LoopBlock]) -> set[str]:
    ordered: set[str] = set()
    for loop in loops:
        for source in loop.sources:
            source_pattern = re.escape(source).replace(r"\.", r"\s*\.\s*")
            strict_re = re.compile(
                rf"\brequire\s*\([^;{{}}]*(?:"
                rf"{source_pattern}\s*\[[^\]]+\]\s*>\s*{source_pattern}\s*\[[^\]]*-\s*1[^\]]*\]|"
                rf"{source_pattern}\s*\[[^\]]*-\s*1[^\]]*\]\s*<\s*{source_pattern}\s*\[[^\]]+\])",
                re.S,
            )
            if strict_re.search(function.body):
                ordered.add(source)
    return ordered


def has_per_position_equality(function: FunctionBlock, loops: list[LoopBlock]) -> bool:
    sources = sorted(distinct_sources(tuple(loops)))
    if len(sources) < 2:
        return False
    require_conditions = [validation.condition for validation in extract_call_conditions(function, "require")]
    for left_index, left in enumerate(sources):
        for right in sources[left_index + 1 :]:
            left_pattern = re.escape(left).replace(r"\.", r"\s*\.\s*")
            right_pattern = re.escape(right).replace(r"\.", r"\s*\.\s*")
            pair_re = re.compile(
                rf"(?:{left_pattern}\s*\[[^\]]+\]\s*==\s*{right_pattern}\s*\[[^\]]+\]|"
                rf"{right_pattern}\s*\[[^\]]+\]\s*==\s*{left_pattern}\s*\[[^\]]+\])",
                re.S,
            )
            if any(pair_re.search(condition) for condition in require_conditions):
                return True
    return False


def has_keyed_element_require(function: FunctionBlock, loops: list[LoopBlock]) -> bool:
    refs = element_reference_regexes(loops)
    conditions = [validation.condition for validation in extract_call_conditions(function, "require")]
    for ref in refs:
        keyed_re = rf"\b[A-Za-z_][A-Za-z0-9_]*\s*\[\s*(?:{ref})\s*\]"
        if any(re.search(keyed_re, condition, re.S) for condition in conditions):
            return True
    return False


def has_per_element_defense(function: FunctionBlock, loops: list[LoopBlock]) -> bool:
    relevant_sources = distinct_sources(tuple(loops))
    ordered_sources = strict_ordered_sources(function, loops)
    if relevant_sources and relevant_sources.issubset(ordered_sources):
        return True
    return (
        has_keyed_element_assignment(function, loops)
        or has_seen_guard(function, loops)
        or has_keyed_element_require(function, loops)
        or has_per_position_equality(function, loops)
    )


def has_value_sink(function: FunctionBlock) -> bool:
    return bool(
        VALUE_CALL_RE.search(function.body)
        or ASSET_TRANSFER_RE.search(function.body)
        or BALANCE_INCREMENT_RE.search(function.body)
    )


def find_single_scalar_candidates(function: FunctionBlock, loops: list[LoopBlock], mutations: list[Mutation]) -> list[Candidate]:
    by_var: dict[str, list[Mutation]] = {}
    for mutation in mutations:
        by_var.setdefault(mutation.var, []).append(mutation)

    candidates: list[Candidate] = []
    for var, var_mutations in by_var.items():
        positives = [item for item in var_mutations if item.direction > 0 and item.loop.sources]
        negatives = [item for item in var_mutations if item.direction < 0 and item.loop.sources]
        for positive in positives:
            for negative in negatives:
                if positive.loop == negative.loop:
                    continue
                candidate_loops = (positive.loop, negative.loop)
                if len(distinct_sources(candidate_loops)) < 2:
                    continue
                cutoff = max(positive.loop.end, negative.loop.end)
                validation = find_validation_after(function, var, cutoff)
                if validation is None:
                    continue
                candidates.append(Candidate(mode="single_scalar_net_balance", vars=(var,), loops=candidate_loops, validation=validation))
    return candidates


def find_two_scalar_candidates(function: FunctionBlock, loops: list[LoopBlock], mutations: list[Mutation]) -> list[Candidate]:
    by_var: dict[str, list[Mutation]] = {}
    for mutation in mutations:
        by_var.setdefault(mutation.var, []).append(mutation)

    candidates: list[Candidate] = []
    vars_sorted = sorted(by_var)
    for left_index, left_var in enumerate(vars_sorted):
        for right_var in vars_sorted[left_index + 1 :]:
            left_loops = [item.loop for item in by_var[left_var] if item.direction > 0 and item.loop.sources]
            right_loops = [item.loop for item in by_var[right_var] if item.direction > 0 and item.loop.sources]
            if not left_loops or not right_loops:
                continue
            for left_loop in left_loops:
                for right_loop in right_loops:
                    candidate_loops = (left_loop, right_loop)
                    if left_loop == right_loop or len(distinct_sources(candidate_loops)) < 2:
                        continue
                    cutoff = max(left_loop.end, right_loop.end)
                    validation = find_validation_after(function, left_var, cutoff, right_var)
                    if validation is None:
                        validation = find_validation_after(function, right_var, cutoff, left_var)
                    if validation is not None:
                        candidates.append(Candidate(mode="two_scalar_count_equality", vars=(left_var, right_var), loops=candidate_loops, validation=validation))
    return candidates


def build_finding(path: Path, raw_text: str, function: FunctionBlock, candidate: Candidate, index: int) -> dict[str, Any]:
    severity = "HIGH" if has_value_sink(function) else "MEDIUM"
    sources = sorted(distinct_sources(candidate.loops))
    return {
        "id": f"AGGREGATE-COUNTER-MULTISET-{index:03d}",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "severity": severity,
        "title": "Scalar aggregate counter is used as a multiset equality proof",
        "file": str(path),
        "line": line_for(raw_text, min(loop.start for loop in candidate.loops)),
        "function": function.name,
        "reason": (
            "the function iterates distinct identifier collections, mutates scalar occurrence "
            "counter state across those loops, then validates only the scalar balance without "
            "visible per-identifier occurrence tracking"
        ),
        "evidence": compact(candidate.validation.condition),
        "signals": {
            "mode": candidate.mode,
            "scalar_variables": list(candidate.vars),
            "collection_sources": sources,
            "scalar_only_validation": candidate.validation.kind,
            "per_element_tracking_absent": True,
            "value_creating_sink": severity == "HIGH",
        },
    }


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(raw_text)
    findings: list[dict[str, Any]] = []
    for function in extract_functions(code):
        loops = extract_loop_blocks(function)
        if len(loops) < 2:
            continue
        mutations = [mutation for loop in loops for mutation in extract_mutations(loop)]
        if not mutations:
            continue
        candidates = find_single_scalar_candidates(function, loops, mutations)
        candidates.extend(find_two_scalar_candidates(function, loops, mutations))
        emitted: set[tuple[str, tuple[str, ...], tuple[int, ...]]] = set()
        for candidate in candidates:
            relevant_loops = list(candidate.loops)
            key = (candidate.mode, candidate.vars, tuple(loop.start for loop in candidate.loops))
            if key in emitted:
                continue
            emitted.add(key)
            if has_per_element_defense(function, relevant_loops):
                continue
            findings.append(build_finding(path, raw_text, function, candidate, len(findings) + 1))
    return findings


def is_source_file(path: Path) -> bool:
    return path.suffix == ".sol" and not EXCLUDED_FILE_RE.search(path.name)


def iter_solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if is_source_file(target) else []
    files: list[Path] = []
    for root, dirs, names in os.walk(target):
        dirs[:] = [name for name in dirs if name not in EXCLUDED_DIRS and not name.startswith(".")]
        for name in names:
            candidate = Path(root) / name
            if is_source_file(candidate):
                files.append(candidate)
    return sorted(files)


def severity_summary(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for finding in findings:
        severity = str(finding.get("severity", "")).upper()
        if severity in counts:
            counts[severity] += 1
    return counts


def summarize(findings: list[dict[str, Any]], files_scanned: int) -> dict[str, Any]:
    by_severity = severity_summary(findings)
    return {
        "files_scanned": files_scanned,
        "findings": len(findings),
        "critical": by_severity["CRITICAL"],
        "high": by_severity["HIGH"],
        "medium": by_severity["MEDIUM"],
        "by_severity": by_severity,
    }


def result_payload(target: Path, findings: list[dict[str, Any]], files_scanned: int, errors: list[str]) -> dict[str, Any]:
    return {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "target": str(target),
        "status": "error" if errors else ("review-needed" if findings else "pass"),
        "summary": summarize(findings, files_scanned),
        "findings": findings,
        "errors": errors,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity .sol file or directory to scan")
    parser.add_argument("--enforce", action="store_true", help="exit 1 when any HIGH finding is present")
    parser.add_argument("--report", help="optional path for the JSON report")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = Path(args.target).expanduser().resolve(strict=False)
    if not target.exists():
        print(f"target does not exist: {args.target}", file=sys.stderr)
        return 2

    files = iter_solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    if not files:
        errors.append("no Solidity files found")
    for file_path in files:
        try:
            findings.extend(scan_file(file_path))
        except OSError as exc:
            errors.append(f"{file_path}: {exc}")

    payload = display_paths(result_payload(target, findings, len(files), errors), target, args.target)
    output = json.dumps(payload, indent=2, sort_keys=True)
    print(output)

    if args.report:
        try:
            report_path = Path(args.report).expanduser().resolve(strict=False)
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(output + "\n", encoding="utf-8")
        except (OSError, ValueError) as exc:
            print(f"report error: {exc}", file=sys.stderr)
            return 2

    if errors:
        return 2
    if args.enforce and payload["summary"]["high"] > 0:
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
