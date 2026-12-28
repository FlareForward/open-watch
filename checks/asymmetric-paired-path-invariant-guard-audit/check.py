#!/usr/bin/env python3
"""Offline detector for asymmetric invariant guards across inverse Solidity paths."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


DETECTOR = "asymmetric-paired-path-invariant-guard-audit"
VULN_CLASS = "asymmetric-paired-path-invariant-guard"
SCHEMA = "openwatch.findings.v1"

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
FUNC_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
MODIFIER_RE = re.compile(r"\bmodifier\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:\(|\{)", re.M)
CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")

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
TYPE_WORDS = {
    "address",
    "bool",
    "bytes",
    "bytes32",
    "int",
    "int256",
    "string",
    "uint",
    "uint8",
    "uint16",
    "uint32",
    "uint64",
    "uint96",
    "uint128",
    "uint256",
}
CALL_NOISE = {
    "require",
    "assert",
    "revert",
    "if",
    "for",
    "while",
    "return",
    "emit",
    "new",
    "delete",
    "unchecked",
    "abi",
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

ONE_PRICE_LITERAL_RE = re.compile(
    r"\b(?:1e(?:6|8|18)|1\s+ether|1000000|100000000|1000000000000000000|10\s*\*\*\s*(?:6|8|18))\b",
    re.I,
)
NEAR_ONE_PRICE_RE = re.compile(r"\b(?:0\.\d+e(?:6|8|18)|1\.\d+e(?:6|8|18))\b", re.I)
PARISH_NAME_RE = re.compile(
    r"(?:^|_)(?:PAR|PEG|ONE|ONE_DOLLAR|DOLLAR|USD|TARGET|REFERENCE|REDEMPTION)(?:_|$)|"
    r"(?:Par|Peg|Dollar|Usd|USD|Target|Reference|Redemption)",
)
VALUE_CONTEXT_RE = re.compile(
    r"(?:price|rate|value|collateral|reserve|asset|underlying|payout|redeem|redemption|"
    r"credit|par|peg|usd|dollar|amountOut|assetsOut|underlyingOut|collateralOut)",
    re.I,
)
PRICE_WORD_RE = re.compile(r"(?:price|oracle|answer|rate|quote|peg|par|nav|twap|feed)", re.I)
PEG_WORD_RE = re.compile(r"(?:peg|depeg|par|one[_A-Za-z0-9]*dollar|target[_A-Za-z0-9]*price)", re.I)
STALE_WORD_RE = re.compile(
    r"(?:updatedAt|answeredInRound|startedAt|block\s*\.\s*timestamp|stale|staleness|"
    r"heartbeat|maxAge|maxDelay|maxStale|fresh|freshness)",
    re.I,
)
BOUND_WORD_RE = re.compile(
    r"(?:minOut|maxOut|amountOutMinimum|minAmount|maxAmount|minPrice|maxPrice|minRate|maxRate|"
    r"lowerBound|upperBound|slippage|bounds?|clamp|deviation|tolerance|MIN_|MAX_)",
    re.I,
)
COMPARATOR_RE = re.compile(r"(?:<=|>=|<|>)")
LIVE_ORACLE_CALL_RE = re.compile(
    r"(?:\b[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)?"
    r"(?:latestRoundData|latestAnswer|getPrice|getAssetPrice|getUnderlyingPrice|peek|read|"
    r"consult|getQuote|quote|quoteExactInputSingle|getAmountOut|getAmountsOut|getReserves|slot0|observe)\s*\(",
    re.I,
)
ORACLE_OBJECT_RE = re.compile(
    r"\b(?:oracle|priceFeed|feed|aggregator|router|quoter|pool|pair)[A-Za-z0-9_]*\s*\.\s*"
    r"[A-Za-z_][A-Za-z0-9_]*\s*\(",
    re.I,
)
AMM_SPOT_RE = re.compile(
    r"(?:getReserves\s*\(|slot0\s*\(|getAmountOut\s*\(|getAmountsOut\s*\(|quoteExactInputSingle\s*\()",
    re.I,
)
AMM_HINT_RE = re.compile(
    r"(?:thin|lowLiquidity|reserve0|reserve1|uniswap|sushiswap|pancake|curve|balancer|"
    r"camelot|aerodrome|pair|pool|amm)",
    re.I,
)
TWAP_RE = re.compile(r"(?:twap|cumulative|timeWeighted|movingAverage|observe\s*\()", re.I)
MINT_CALL_RE = re.compile(r"\b(?:_mint|_mintShares|mintShares|_issue|issueShares)\s*\(", re.I)
BURN_CALL_RE = re.compile(r"\b(?:_burn|_burnShares|burnShares|_redeemShares|redeemShares)\s*\(", re.I)
INC_OP_RE = re.compile(
    r"(?P<lhs>(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)?[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]+\])?)\s*(?:\+\+|\+=)",
    re.S,
)
DEC_OP_RE = re.compile(
    r"(?P<lhs>(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)?[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]+\])?)\s*(?:--|-=)",
    re.S,
)
ASSIGN_RE = re.compile(
    r"(?P<lhs>(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)?[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]+\])?)"
    r"\s*=\s*(?P<rhs>[^;{}]+);",
    re.S,
)
STATE_NOISE = {
    "msg",
    "sender",
    "value",
    "block",
    "timestamp",
    "tx",
    "origin",
    "address",
    "this",
    "true",
    "false",
}

INVERSE_ACTIONS = [
    ("mint", "redeem"),
    ("mint", "burn"),
    ("deposit", "withdraw"),
    ("deposit", "redeem"),
    ("wrap", "unwrap"),
    ("stake", "unstake"),
    ("open", "close"),
    ("join", "exit"),
    ("enter", "exit"),
    ("lock", "unlock"),
    ("issue", "redeem"),
    ("subscribe", "redeem"),
    ("supply", "withdraw"),
]
ENTRY_ACTIONS = {left for left, _ in INVERSE_ACTIONS}
EXIT_ACTIONS = {right for _, right in INVERSE_ACTIONS}


@dataclass(frozen=True)
class Block:
    name: str
    kind: str
    start: int
    body_start: int
    end: int
    source: str
    body: str


@dataclass(frozen=True)
class FunctionProfile:
    block: Block
    visibility: str
    modifiers: tuple[str, ...]
    increases: frozenset[str]
    decreases: frozenset[str]
    guards: frozenset[str]
    evidence: dict[str, list[str]]


@dataclass(frozen=True)
class Pair:
    first: FunctionProfile
    second: FunctionProfile
    reason: str
    accounting_overlap: tuple[str, ...]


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


def extract_blocks(code: str, pattern: re.Pattern[str], kind: str) -> list[Block]:
    blocks: list[Block] = []
    for match in pattern.finditer(code):
        brace = code.find("{", match.end())
        semicolon = code.find(";", match.end())
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue
        end = find_matching_pair(code, brace, "{", "}")
        if end == -1:
            continue
        blocks.append(
            Block(
                name=match.group("name"),
                kind=kind,
                start=match.start(),
                body_start=brace + 1,
                end=end,
                source=code[match.start() : end + 1],
                body=code[brace + 1 : end],
            )
        )
    return blocks


def block_header(block: Block) -> str:
    brace = block.source.find("{")
    return block.source[:brace] if brace != -1 else block.source


def visibility_of(block: Block) -> str:
    header = block_header(block)
    for visibility in ("external", "public", "internal", "private"):
        if re.search(rf"\b{visibility}\b", header):
            return visibility
    return "unknown"


def header_after_params(block: Block) -> str:
    header = block_header(block)
    open_paren = header.find("(")
    if open_paren == -1:
        return header
    close_paren = find_matching_pair(header, open_paren, "(", ")")
    if close_paren == -1:
        return header
    after = header[close_paren + 1 :]
    after = re.sub(r"\breturns\s*\([^)]*\)", " ", after, flags=re.I)
    after = re.sub(r"\boverride\s*\([^)]*\)", " ", after, flags=re.I)
    return after


def modifier_names(block: Block, definitions: dict[str, Block]) -> tuple[str, ...]:
    if block.kind != "function":
        return ()
    names: list[str] = []
    for token in IDENT_RE.findall(header_after_params(block)):
        if token in QUALIFIER_WORDS or token in TYPE_WORDS:
            continue
        if token in definitions and definitions[token].kind == "modifier":
            names.append(token)
    return tuple(dict.fromkeys(names))


def extract_par_constants(code: str) -> set[str]:
    constants: set[str] = set()
    for match in re.finditer(r"\bconstant\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<value>[^;]+);", code, re.S):
        name = match.group("name")
        value = match.group("value")
        if PARISH_NAME_RE.search(name) and ONE_PRICE_LITERAL_RE.search(value):
            constants.add(name)
    return constants


def extract_call_args(text: str, names: tuple[str, ...]) -> list[str]:
    args: list[str] = []
    name_re = "|".join(re.escape(name) for name in names)
    for match in re.finditer(rf"\b(?:{name_re})\s*\(", text):
        open_paren = text.find("(", match.start())
        close_paren = find_matching_pair(text, open_paren, "(", ")")
        if close_paren != -1:
            args.append(text[open_paren + 1 : close_paren])
    return args


def add_evidence(evidence: dict[str, list[str]], feature: str, text: str) -> None:
    evidence.setdefault(feature, [])
    snippet = compact(text)
    if snippet and snippet not in evidence[feature]:
        evidence[feature].append(snippet)


def statement_slices(text: str) -> list[str]:
    statements: list[str] = []
    start = 0
    for match in re.finditer(r";", text):
        statements.append(text[start : match.end()])
        start = match.end()
    tail = text[start:].strip()
    if tail:
        statements.append(tail)
    return statements


def direct_guard_features(text: str, par_constants: set[str]) -> tuple[set[str], dict[str, list[str]]]:
    features: set[str] = set()
    evidence: dict[str, list[str]] = {}

    if LIVE_ORACLE_CALL_RE.search(text) or ORACLE_OBJECT_RE.search(text):
        features.add("oracle_live")
        add_evidence(evidence, "oracle_live", LIVE_ORACLE_CALL_RE.search(text).group(0) if LIVE_ORACLE_CALL_RE.search(text) else text)

    if AMM_SPOT_RE.search(text) or (AMM_HINT_RE.search(text) and LIVE_ORACLE_CALL_RE.search(text)):
        features.add("amm_price")
        add_evidence(evidence, "amm_price", AMM_SPOT_RE.search(text).group(0) if AMM_SPOT_RE.search(text) else text)
        if AMM_SPOT_RE.search(text) and not TWAP_RE.search(text):
            features.add("spot_amm_price")
            add_evidence(evidence, "spot_amm_price", AMM_SPOT_RE.search(text).group(0))

    for condition in extract_call_args(text, ("require", "assert")) + extract_call_args(text, ("if",)):
        has_comparator = bool(COMPARATOR_RE.search(condition))
        has_price = bool(PRICE_WORD_RE.search(condition))
        has_bound = bool(BOUND_WORD_RE.search(condition))
        has_peg = bool(PEG_WORD_RE.search(condition))
        has_oneish = bool(ONE_PRICE_LITERAL_RE.search(condition) or NEAR_ONE_PRICE_RE.search(condition))
        if STALE_WORD_RE.search(condition) and has_comparator:
            features.add("staleness_check")
            add_evidence(evidence, "staleness_check", condition)
        if has_comparator and (has_bound or (has_price and (has_oneish or re.search(r"\b(?:MIN|MAX|LOWER|UPPER)[A-Za-z0-9_]*\b", condition)))):
            features.add("bounds_check")
            add_evidence(evidence, "bounds_check", condition)
        if has_comparator and (has_peg or (has_price and has_oneish)):
            features.add("peg_check")
            features.add("bounds_check")
            add_evidence(evidence, "peg_check", condition)

    if re.search(r"\b[A-Za-z_][A-Za-z0-9_]*(?:require|check|validate|guard)[A-Za-z0-9_]*(?:Peg|Price|Oracle|Fresh|Bound)", text):
        features.add("guard_helper_call")
        add_evidence(evidence, "guard_helper_call", text)

    for statement in statement_slices(text):
        uses_par_constant = any(re.search(rf"\b{re.escape(name)}\b", statement) for name in par_constants)
        literal_par_assignment = (
            bool(ONE_PRICE_LITERAL_RE.search(statement))
            and bool(VALUE_CONTEXT_RE.search(statement))
            and bool(re.search(r"(?:=|return\b)", statement))
        )
        if (uses_par_constant and (VALUE_CONTEXT_RE.search(statement) or ("*" in statement and "/" in statement))) or literal_par_assignment:
            features.add("hardcoded_par")
            add_evidence(evidence, "hardcoded_par", statement)
            break

    return features, evidence


def merge_feature_sets(target: set[str], target_evidence: dict[str, list[str]], source: set[str], source_evidence: dict[str, list[str]]) -> None:
    target.update(source)
    for feature, snippets in source_evidence.items():
        for snippet in snippets:
            add_evidence(target_evidence, feature, snippet)


def collect_guard_features(
    block: Block,
    definitions: dict[str, Block],
    par_constants: set[str],
    seen: frozenset[str] = frozenset(),
) -> tuple[set[str], dict[str, list[str]]]:
    if block.name in seen:
        return set(), {}
    seen = seen | {block.name}
    features, evidence = direct_guard_features(block.body, par_constants)

    for mod_name in modifier_names(block, definitions):
        modifier = definitions.get(mod_name)
        if modifier is None:
            continue
        mod_features, mod_evidence = collect_guard_features(modifier, definitions, par_constants, seen)
        merge_feature_sets(features, evidence, mod_features, mod_evidence)

    for call in CALL_RE.findall(block.body):
        if call in CALL_NOISE or call == block.name or call not in definitions:
            continue
        called = definitions[call]
        direct_called_features, _ = direct_guard_features(called.body, par_constants)
        guardish_name = re.search(r"(?:require|check|validate|guard|peg|price|oracle|fresh|stale|bound|par)", call, re.I)
        if not direct_called_features and not guardish_name and called.kind != "modifier":
            continue
        called_features, called_evidence = collect_guard_features(called, definitions, par_constants, seen)
        merge_feature_sets(features, evidence, called_features, called_evidence)

    return features, evidence


def normalize_accounting_var(raw: str) -> str | None:
    text = re.sub(r"\s+", "", raw)
    text = text.split("[", 1)[0]
    text = text.split(".")[-1]
    if not text:
        return None
    lower = text.lower()
    if lower in STATE_NOISE or lower in TYPE_WORDS or len(lower) < 2:
        return None
    return lower


def accounting_deltas(body: str) -> tuple[set[str], set[str]]:
    increases: set[str] = set()
    decreases: set[str] = set()
    for match in INC_OP_RE.finditer(body):
        normalized = normalize_accounting_var(match.group("lhs"))
        if normalized:
            increases.add(normalized)
    for match in DEC_OP_RE.finditer(body):
        normalized = normalize_accounting_var(match.group("lhs"))
        if normalized:
            decreases.add(normalized)
    for match in ASSIGN_RE.finditer(body):
        lhs = normalize_accounting_var(match.group("lhs"))
        if not lhs:
            continue
        rhs = match.group("rhs")
        if re.search(rf"\b{re.escape(lhs)}\b\s*\+", rhs) or re.search(rf"\+\s*\b{re.escape(lhs)}\b", rhs):
            increases.add(lhs)
        if re.search(rf"\b{re.escape(lhs)}\b\s*-", rhs):
            decreases.add(lhs)
    if MINT_CALL_RE.search(body):
        increases.add("token_supply")
    if BURN_CALL_RE.search(body):
        decreases.add("token_supply")
    return increases, decreases


def action_for_name(name: str) -> str | None:
    lower = name.lower().lstrip("_")
    for action in sorted(ENTRY_ACTIONS | EXIT_ACTIONS, key=len, reverse=True):
        if lower == action or lower.startswith(action):
            return action
    return None


def public_surface(profile: FunctionProfile) -> bool:
    return profile.visibility in {"external", "public"}


def name_pair_order(a: FunctionProfile, b: FunctionProfile) -> tuple[FunctionProfile, FunctionProfile] | None:
    aa = action_for_name(a.block.name)
    bb = action_for_name(b.block.name)
    for left, right in INVERSE_ACTIONS:
        if aa == left and bb == right:
            return a, b
        if aa == right and bb == left:
            return b, a
    return None


def build_profiles(code: str) -> list[FunctionProfile]:
    functions = extract_blocks(code, FUNC_RE, "function")
    modifiers = extract_blocks(code, MODIFIER_RE, "modifier")
    definitions = {block.name: block for block in functions + modifiers}
    par_constants = extract_par_constants(code)

    profiles: list[FunctionProfile] = []
    for block in functions:
        visibility = visibility_of(block)
        mods = modifier_names(block, definitions)
        increases, decreases = accounting_deltas(block.body)
        guards, evidence = collect_guard_features(block, definitions, par_constants)
        profiles.append(
            FunctionProfile(
                block=block,
                visibility=visibility,
                modifiers=mods,
                increases=frozenset(increases),
                decreases=frozenset(decreases),
                guards=frozenset(guards),
                evidence=evidence,
            )
        )
    return profiles


def identify_pairs(profiles: list[FunctionProfile]) -> list[Pair]:
    candidates = [profile for profile in profiles if public_surface(profile)]
    pairs: dict[tuple[str, str], Pair] = {}

    for i, first in enumerate(candidates):
        for second in candidates[i + 1 :]:
            ordered = name_pair_order(first, second)
            overlap: set[str] = set()
            reason = ""
            if ordered is not None:
                left, right = ordered
                overlap = (set(left.increases) & set(right.decreases)) | (set(right.increases) & set(left.decreases))
                reason = "inverse-name"
            else:
                inc_dec = set(first.increases) & set(second.decreases)
                dec_inc = set(first.decreases) & set(second.increases)
                if inc_dec:
                    left, right = first, second
                    overlap = inc_dec
                    reason = "opposite-accounting-delta"
                elif dec_inc:
                    left, right = second, first
                    overlap = dec_inc
                    reason = "opposite-accounting-delta"
                else:
                    continue
            key = tuple(sorted((left.block.name, right.block.name)))
            pairs[key] = Pair(left, right, reason, tuple(sorted(overlap)))
    return list(pairs.values())


def has_live_validation(profile: FunctionProfile) -> bool:
    return bool(profile.guards & {"oracle_live", "peg_check", "bounds_check", "staleness_check", "amm_price"})


def has_peg_or_oracle_guard(profile: FunctionProfile) -> bool:
    return bool(profile.guards & {"oracle_live", "peg_check", "bounds_check"})


def severity_for(guarded: FunctionProfile, missing_guard: str) -> str:
    if "spot_amm_price" in guarded.guards or ("amm_price" in guarded.guards and "staleness_check" not in guarded.guards):
        return "CRITICAL"
    if missing_guard in {"peg/oracle check", "staleness check", "bounds/slippage check"}:
        return "HIGH"
    return "MEDIUM"


def finding_for_asymmetry(pair: Pair, path: Path, code: str) -> dict[str, Any] | None:
    sides = ((pair.first, pair.second), (pair.second, pair.first))

    for guarded, unguarded in sides:
        if has_live_validation(guarded) and "hardcoded_par" in unguarded.guards and not has_peg_or_oracle_guard(unguarded):
            missing_guard = "peg/oracle check"
            return make_finding(pair, guarded, unguarded, missing_guard, path, code)

    for guarded, unguarded in sides:
        guarded_uses_price = bool(guarded.guards & {"oracle_live", "amm_price", "peg_check", "hardcoded_par"})
        unguarded_uses_value = bool(unguarded.guards & {"oracle_live", "amm_price", "hardcoded_par"})
        if "staleness_check" in guarded.guards and "staleness_check" not in unguarded.guards and (guarded_uses_price or unguarded_uses_value):
            return make_finding(pair, guarded, unguarded, "staleness check", path, code)

    for guarded, unguarded in sides:
        guarded_has_bounds = bool(guarded.guards & {"bounds_check", "peg_check"})
        unguarded_has_bounds = bool(unguarded.guards & {"bounds_check", "peg_check"})
        unguarded_uses_value = bool(unguarded.guards & {"oracle_live", "amm_price", "hardcoded_par"})
        if guarded_has_bounds and not unguarded_has_bounds and unguarded_uses_value:
            return make_finding(pair, guarded, unguarded, "bounds/slippage check", path, code)

    return None


def make_finding(pair: Pair, guarded: FunctionProfile, unguarded: FunctionProfile, missing_guard: str, path: Path, code: str) -> dict[str, Any]:
    severity = severity_for(guarded, missing_guard)
    if missing_guard == "peg/oracle check":
        exploit_sketch = (
            f"{guarded.block.name} validates a live price or peg, but {unguarded.block.name} credits value at hardcoded par. "
            f"An attacker can manipulate or depeg the guarded-side price, enter through {guarded.block.name}, then exit through "
            f"{unguarded.block.name} at par to drain reserves."
        )
    elif missing_guard == "staleness check":
        exploit_sketch = (
            f"{guarded.block.name} enforces price freshness, but {unguarded.block.name} does not. A stale price can be used on "
            f"one side of the inverse path while the sibling path assumes a fresh invariant."
        )
    else:
        exploit_sketch = (
            f"{guarded.block.name} enforces bounds or slippage limits, but {unguarded.block.name} does not. Round-tripping across "
            f"the pair can bypass the bounded invariant on the weaker side."
        )
    return {
        "vuln_class": VULN_CLASS,
        "file": str(path),
        "line": line_for(code, min(pair.first.block.start, pair.second.block.start)),
        "pair": [pair.first.block.name, pair.second.block.name],
        "pair_reason": pair.reason,
        "accounting_overlap": list(pair.accounting_overlap),
        "guarded_fn": guarded.block.name,
        "unguarded_fn": unguarded.block.name,
        "missing_guard": missing_guard,
        "why": (
            f"Function `{unguarded.block.name}` omits the {missing_guard} enforced by "
            f"its inverse path `{guarded.block.name}`, so the pair can apply inconsistent "
            "value checks."
        ),
        "exploit_sketch": exploit_sketch,
        "severity": severity,
        "evidence": {
            "guarded_guards": sorted(guarded.guards),
            "unguarded_guards": sorted(unguarded.guards),
            "guarded_evidence": guarded.evidence,
            "unguarded_evidence": unguarded.evidence,
        },
    }


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8", errors="ignore")
    code = strip_comments_and_strings(raw)
    profiles = build_profiles(code)
    findings: list[dict[str, Any]] = []
    for pair in identify_pairs(profiles):
        finding = finding_for_asymmetry(pair, path, code)
        if finding is not None:
            findings.append(finding)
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
    findings.sort(key=lambda item: (item.get("file", ""), item.get("line", 0), item.get("pair", [])))
    if not files:
        errors.append({"error": "no Solidity files found"})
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
    parser = argparse.ArgumentParser(description="Detect asymmetric invariant guards across inverse Solidity paths.")
    parser.add_argument("paths", nargs="+", help="Solidity file(s) or repo directories to scan")
    parser.add_argument("--report", help="Optional path for the JSON report")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    report_path = Path(args.report).expanduser().resolve(strict=False) if args.report else None

    output = build_output(args.paths)
    text = json.dumps(output, indent=2, sort_keys=True)
    print(text)

    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(text + "\n", encoding="utf-8")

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
