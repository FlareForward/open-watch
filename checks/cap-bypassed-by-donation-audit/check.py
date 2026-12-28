#!/usr/bin/env python3
"""Lexically screen Solidity for CBD-001 cap bypass by donation."""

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
from typing import Iterable, Sequence


DETECTOR = "cap-bypassed-by-donation-audit"
RULE_ID = "CBD-001"
RULE_TEXT = (
    "A state-derived cap guards an asset-entry path while a raw-balance-derived rate or asset "
    "value reaches a collateral or borrowing sink, and at least one sink lacks a cap recheck "
    "with no rate-used internal or paired virtual accounting mitigation recognized."
)

CAP_NAME_RE = re.compile(
    r"\b_?[A-Za-z0-9_]*(?:cap|limit|max)[A-Za-z0-9_]*\b", re.IGNORECASE
)
ENTRY_NAME_RE = re.compile(r"^(?:mint|deposit|supply|stake)(?:for)?$", re.IGNORECASE)
COMPARISON_RE = re.compile(r"<=|>=|==|!=|(?<![<>=!])<(?![<=])|(?<![<>=!])>(?![>=])")
GUARD_RE = re.compile(r"\b(?:require|assert|if)\s*\(|\brevert\b|\?", re.IGNORECASE)
ARITHMETIC_RE = re.compile(r"[*/+\-]")
SHARE_CLAIM_RE = re.compile(
    r"\btotalSupply\b|\b(?:share|shares|balance|balances|unit|units|credit|credits)"
    r"[A-Za-z0-9_]*\s*\[",
    re.IGNORECASE,
)
CALL_RE = re.compile(
    r"(?:(?:\b[A-Za-z_][A-Za-z0-9_]*|\bthis|\bsuper)\s*\.\s*)?"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
QUALIFIED_CALL_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
CONTRACT_RE = re.compile(
    r"\b(?:abstract\s+)?contract\s+([A-Za-z_][A-Za-z0-9_]*)([^;{]*)\{"
)
FUNCTION_RE = re.compile(r"\b(function|modifier)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
STATE_SCALAR_RE = re.compile(
    r"\b(?:u?int(?:8|16|32|64|128|256)?|address|bool|bytes(?:8|16|32)?)\s+"
    r"(?:(?:public|private|internal|constant|immutable)\s+)*"
    r"([A-Za-z_][A-Za-z0-9_]*)\b"
)
VIRTUAL_ASSET_RE = re.compile(r"virtual[A-Za-z0-9_]*assets?", re.IGNORECASE)
VIRTUAL_SHARE_RE = re.compile(
    r"virtual[A-Za-z0-9_]*shares?|decimalsOffset", re.IGNORECASE
)
EFFECT_RE = re.compile(
    r"(?:\+=|-=|\*=|/=|(?<![=!<>])=(?!=))|\.\s*(?:transfer|transferFrom|borrow)\s*\("
)
RATE_HELPER_NAME_RE = re.compile(
    r"^(?:_?rate|exchangeRate[A-Za-z0-9_]*|totalAssets|getCash[A-Za-z0-9_]*|_?cash)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CodeBlock:
    key: str
    contract: str
    kind: str
    name: str
    header: str
    body: str
    start: int
    body_start: int


@dataclass(frozen=True)
class ContractBlock:
    name: str
    header: str
    bases: tuple[str, ...]
    body: str
    start: int
    body_start: int


def _mask_noncode(source: str) -> str:
    chars = list(source)
    index = 0
    state = "code"
    quote = ""
    while index < len(chars):
        current = chars[index]
        following = chars[index + 1] if index + 1 < len(chars) else ""
        if state == "code":
            if current == "/" and following == "/":
                chars[index] = chars[index + 1] = " "
                index += 2
                state = "line-comment"
                continue
            if current == "/" and following == "*":
                chars[index] = chars[index + 1] = " "
                index += 2
                state = "block-comment"
                continue
            if current in {'"', "'"}:
                quote = current
                chars[index] = " "
                index += 1
                state = "string"
                continue
        elif state == "line-comment":
            if current == "\n":
                state = "code"
            else:
                chars[index] = " "
        elif state == "block-comment":
            if current == "*" and following == "/":
                chars[index] = chars[index + 1] = " "
                index += 2
                state = "code"
                continue
            if current != "\n":
                chars[index] = " "
        else:
            if current == "\\":
                chars[index] = " "
                if index + 1 < len(chars) and chars[index + 1] != "\n":
                    chars[index + 1] = " "
                index += 2
                continue
            if current == quote:
                chars[index] = " "
                index += 1
                state = "code"
                continue
            if current != "\n":
                chars[index] = " "
        index += 1
    return "".join(chars)


def _clean_source(source: str) -> str:
    mask_noncode = True  # DET: comment-string-masking
    return _mask_noncode(source) if mask_noncode else source


def _closing_brace(text: str, opening: int) -> int | None:
    depth = 0
    for index in range(opening, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return None


def _contracts(clean: str) -> list[ContractBlock]:
    result: list[ContractBlock] = []
    for match in CONTRACT_RE.finditer(clean):
        opening = clean.find("{", match.start(), match.end())
        closing = _closing_brace(clean, opening)
        if closing is None:
            continue
        header = match.group(2)
        inheritance = re.search(r"\bis\s+(.+)$", header)
        bases: list[str] = []
        if inheritance:
            for item in inheritance.group(1).split(","):
                base = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", item)
                if base:
                    bases.append(base.group(1))
        result.append(
            ContractBlock(
                name=match.group(1),
                header=header,
                bases=tuple(bases),
                body=clean[opening + 1 : closing],
                start=match.start(),
                body_start=opening + 1,
            )
        )
    return result


def _functions(contract: ContractBlock) -> list[CodeBlock]:
    result: list[CodeBlock] = []
    body = contract.body
    for match in FUNCTION_RE.finditer(body):
        opening = body.find("{", match.end())
        declaration_end = body.find(";", match.end())
        if opening < 0 or (declaration_end >= 0 and declaration_end < opening):
            continue
        closing = _closing_brace(body, opening)
        if closing is None:
            continue
        absolute_start = contract.body_start + match.start()
        absolute_body = contract.body_start + opening + 1
        result.append(
            CodeBlock(
                key=f"{contract.name}:{match.group(2)}:{absolute_start}",
                contract=contract.name,
                kind=match.group(1),
                name=match.group(2),
                header=body[match.start() : opening],
                body=body[opening + 1 : closing],
                start=absolute_start,
                body_start=absolute_body,
            )
        )
    return result


def _line(source: str, offset: int) -> int:
    return source.count("\n", 0, max(0, offset)) + 1


def _is_entry_name(name: str) -> bool:
    return bool(ENTRY_NAME_RE.fullmatch(name))


def _guard_has_syntax(body: str) -> bool:
    guard_syntax = bool(GUARD_RE.search(body))  # DET: guard-regex
    return guard_syntax


def _guard_has_comparison(body: str) -> bool:
    guard_comparison = bool(COMPARISON_RE.search(body))  # DET: guard-comparison
    return guard_comparison


def _cap_names_in_guard(block: CodeBlock) -> list[str]:
    names = {match.group(0) for match in CAP_NAME_RE.finditer(block.body)}
    if (
        not names
        or not _guard_has_syntax(block.body)
        or not _guard_has_comparison(block.body)
    ):
        return []
    return sorted(names, key=str.lower)


def _call_names(text: str, known_names: set[str]) -> set[str]:
    return {
        match.group(1)
        for match in CALL_RE.finditer(text)
        if match.group(1) in known_names
    }


def _reachable(
    start: str, graph: dict[str, set[str]], transitive: bool = True
) -> set[str]:
    follow_transitive = transitive  # DET: transitive-reachability
    reached: set[str] = set()
    frontier = [start]
    while frontier:
        current = frontier.pop()
        if current in reached:
            continue
        reached.add(current)
        if follow_transitive:
            frontier.extend(sorted(graph.get(current, set()) - reached, reverse=True))
        elif current == start:
            reached.update(graph.get(current, set()))
    return reached


def _top_level_text(contract: ContractBlock, blocks: Sequence[CodeBlock]) -> str:
    chars = list(contract.body)
    for block in blocks:
        if block.contract != contract.name:
            continue
        relative_start = block.start - contract.body_start
        relative_end = block.body_start - contract.body_start + len(block.body) + 1
        for index in range(max(0, relative_start), min(len(chars), relative_end)):
            if chars[index] != "\n":
                chars[index] = " "
    return "".join(chars)


def _effective_contracts(
    contract: ContractBlock, contracts_by_name: dict[str, ContractBlock]
) -> list[ContractBlock]:
    result: list[ContractBlock] = []
    visited: set[str] = set()

    def visit(current: ContractBlock) -> None:
        if current.name in visited:
            return
        visited.add(current.name)
        for base_name in current.bases:
            base = contracts_by_name.get(base_name)
            if base is not None:
                visit(base)
        result.append(current)

    visit(contract)
    return result


def _build_graph(blocks: Sequence[CodeBlock]) -> dict[str, set[str]]:
    name_to_keys: dict[str, set[str]] = {}
    for block in blocks:
        name_to_keys.setdefault(block.name, set()).add(block.key)
    known_names = set(name_to_keys)
    graph: dict[str, set[str]] = {block.key: set() for block in blocks}
    modifiers = [block for block in blocks if block.kind == "modifier"]
    for block in blocks:
        for called_name in _call_names(block.body, known_names):
            graph[block.key].update(name_to_keys[called_name])
        if block.kind == "function":
            for modifier in modifiers:
                if re.search(rf"\b{re.escape(modifier.name)}\b", block.header):
                    graph[block.key].add(modifier.key)
    return graph


def _address_aliases(body: str) -> set[str]:
    return set(
        re.findall(
            r"\baddress\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*address\s*\(\s*this\s*\)",
            body,
            re.IGNORECASE,
        )
    )


def _balance_delta_only(body: str, aliases: set[str]) -> bool:
    address_terms = [r"address\s*\(\s*this\s*\)"] + [
        re.escape(item) for item in aliases
    ]
    address_re = "(?:" + "|".join(address_terms) + ")"
    reads = re.findall(
        rf"\b(?:balanceOf|sharesOf)\s*\(\s*{address_re}\s*\)",
        body,
        re.IGNORECASE,
    )
    return (
        len(reads) >= 2
        and bool(re.search(r"\.\s*(?:transfer|transferFrom)\s*\(", body))
        and bool(re.search(r"\breturn\b[^;]*-[^;]*;", body, re.DOTALL))
    )


def _raw_balance_read(body: str) -> bool:
    aliases = _address_aliases(body)
    address_terms = [r"address\s*\(\s*this\s*\)"] + [
        re.escape(item) for item in aliases
    ]
    address_re = "(?:" + "|".join(address_terms) + ")"
    token_read = bool(
        re.search(
            rf"\b(?:balanceOf|sharesOf)\s*\(\s*{address_re}\s*\)",
            body,
            re.IGNORECASE,
        )
    )
    native_read = bool(
        re.search(r"\baddress\s*\(\s*this\s*\)\s*\.\s*balance\b", body, re.IGNORECASE)
    )
    return (token_read and not _balance_delta_only(body, aliases)) or native_read


def _sink_is_visible(header: str) -> bool:
    sink_visible = bool(
        re.search(r"\b(?:public|external)\b", header)
    )  # DET: sink-public-external
    return sink_visible


def _sink_returns_value(body: str) -> bool:
    sink_returns = bool(re.search(r"\breturn\b", body))  # DET: sink-return
    return sink_returns


def _sink_has_arithmetic(body: str) -> bool:
    sink_arithmetic = bool(ARITHMETIC_RE.search(body))  # DET: sink-arithmetic
    return sink_arithmetic


def _skip_guarded_sink(
    block_key: str, guarded_entry_keys: set[str], raw_function_keys: set[str]
) -> bool:
    skip_guarded = (
        block_key in guarded_entry_keys or block_key in raw_function_keys
    )  # DET: skip-guarded-sinks
    return skip_guarded


def _all_sinks_recheck(checks: Sequence[bool]) -> bool:
    every_sink_rechecks = bool(checks) and all(checks)  # DET: all-sinks-recheck
    return every_sink_rechecks


def _internal_accounting_is_active(
    state_names: set[str], guard_text: str, computation_text: str, update_text: str
) -> bool:
    candidates: list[str] = []
    excluded = {"totalsupply", "totalborrows", "totalreserves"}
    for name in state_names:
        if name.lower() in excluded or CAP_NAME_RE.fullmatch(name):
            continue
        if VIRTUAL_ASSET_RE.search(name) or VIRTUAL_SHARE_RE.search(name):
            continue
        token = re.compile(rf"\b{re.escape(name)}\b")
        update = re.compile(
            rf"\b{re.escape(name)}\b\s*(?:\+=|-=|\*=|/=|(?<![=!<>])=(?!=))"
        )
        if (
            token.search(guard_text)
            and token.search(computation_text)
            and update.search(update_text)
        ):
            candidates.append(name)
    internal_accounting = bool(candidates)  # DET: internal-accounting
    return internal_accounting


def _virtual_accounting_is_active(names: set[str], computation_text: str) -> bool:
    asset_names = {name for name in names if VIRTUAL_ASSET_RE.search(name)}
    share_names = {name for name in names if VIRTUAL_SHARE_RE.search(name)}
    used_assets = any(
        re.search(rf"\b{re.escape(name)}\b", computation_text) for name in asset_names
    )
    used_shares = any(
        re.search(rf"\b{re.escape(name)}\b", computation_text) for name in share_names
    )
    virtual_accounting = used_assets and used_shares  # DET: virtual-accounting
    return virtual_accounting


def _finding_for_contract(
    path: Path,
    source: str,
    contract: ContractBlock,
    all_contracts: Sequence[ContractBlock],
    ordinal: int,
) -> dict[str, object] | None:
    contracts_by_name = {item.name: item for item in all_contracts}
    effective_contracts = _effective_contracts(contract, contracts_by_name)
    blocks = [block for item in effective_contracts for block in _functions(item)]
    functions = [block for block in blocks if block.kind == "function"]
    graph = _build_graph(blocks)
    blocks_by_key = {block.key: block for block in blocks}

    raw_function_keys = {
        block.key for block in functions if _raw_balance_read(block.body)
    }

    def reaches_raw(key: str) -> bool:
        return bool(_reachable(key, graph) & raw_function_keys)

    all_file_functions = [block for item in all_contracts for block in _functions(item)]
    external_guard_by_name: dict[str, list[CodeBlock]] = {}
    for block in all_file_functions:
        if block.kind == "function" and _cap_names_in_guard(block):
            external_guard_by_name.setdefault(block.name, []).append(block)

    cap_sites: list[dict[str, object]] = []
    cap_owner_keys: set[str] = set()
    guarded_entries: list[CodeBlock] = []
    guarded_entry_keys: set[str] = set()
    effective_names = {item.name for item in effective_contracts}
    for entry in functions:
        if not _is_entry_name(entry.name):
            continue
        local_reached = _reachable(entry.key, graph)
        local_guards = sorted(
            [
            blocks_by_key[key]
            for key in local_reached
            if key in blocks_by_key and _cap_names_in_guard(blocks_by_key[key])
            ],
            key=lambda block: (block.start, block.key),
        )
        qualified_names: set[str] = set()
        for key in local_reached:
            called_block = blocks_by_key.get(key)
            if called_block is not None:
                qualified_names.update(
                    match.group(2)
                    for match in QUALIFIED_CALL_RE.finditer(called_block.body)
                )
        hook_guards = [
            hook
            for name in sorted(qualified_names)
            for hook in external_guard_by_name.get(name, [])
            if hook.contract not in effective_names
        ]
        owners = sorted(local_guards + hook_guards, key=lambda block: (block.start, block.key))
        if not owners:
            continue
        guarded_entries.append(entry)
        guarded_entry_keys.add(entry.key)
        for owner in owners:
            if owner.key in cap_owner_keys:
                continue
            cap_owner_keys.add(owner.key)
            cap_sites.append(
                {
                    "kind": owner.kind
                    if owner.contract == entry.contract
                    else "external-hook",
                    "contract": owner.contract,
                    "name": owner.name,
                    "entry": entry.name,
                    "line": _line(source, owner.start),
                    "caps": _cap_names_in_guard(owner),
                }
            )

    cap_guard_present = bool(cap_sites)  # DET: cap-guard-present
    cap_sites.sort(
        key=lambda site: (
            int(site["line"]),
            str(site["contract"]),
            str(site["name"]),
        )
    )
    donation_derivation_present = bool(raw_function_keys) and any(
        reaches_raw(entry.key) for entry in guarded_entries
    )  # DET: donation-derivation-present

    sink_blocks: list[CodeBlock] = []
    for block in functions:
        if _skip_guarded_sink(block.key, guarded_entry_keys, raw_function_keys):
            continue
        if RATE_HELPER_NAME_RE.fullmatch(block.name):
            continue
        if not _sink_is_visible(block.header):
            continue
        if not reaches_raw(block.key):
            continue
        returns_value = _sink_returns_value(block.body)
        has_effect = bool(EFFECT_RE.search(block.body))
        if not (returns_value or has_effect):
            continue
        if not _sink_has_arithmetic(block.body) or not SHARE_CLAIM_RE.search(
            block.body
        ):
            continue
        sink_blocks.append(block)

    rate_sink_present = bool(sink_blocks)  # DET: rate-consuming-sink-present

    sink_rechecks: list[bool] = []
    for sink in sink_blocks:
        sink_rechecks.append(
            any(
                _cap_names_in_guard(blocks_by_key[key])
                for key in _reachable(sink.key, graph)
                if key in blocks_by_key
            )
        )
    all_sinks_recheck = _all_sinks_recheck(sink_rechecks)

    state_names: set[str] = set()
    for item in effective_contracts:
        own_blocks = _functions(item)
        state_names.update(STATE_SCALAR_RE.findall(_top_level_text(item, own_blocks)))
    virtual_names = {
        name
        for name in state_names | {block.name for block in blocks}
        if VIRTUAL_ASSET_RE.search(name) or VIRTUAL_SHARE_RE.search(name)
    }
    guard_blocks = [
        block for block in all_file_functions if block.key in cap_owner_keys
    ]
    guard_text = "\n".join(block.body for block in guard_blocks)
    computation_keys: set[str] = set()
    for sink in sink_blocks:
        computation_keys.update(_reachable(sink.key, graph))
    computation_text = "\n".join(
        blocks_by_key[key].body for key in sorted(computation_keys) if key in blocks_by_key
    )
    update_text = "\n".join(block.body for block in functions)
    internal_accounting = _internal_accounting_is_active(
        state_names, guard_text, computation_text, update_text
    )
    virtual_accounting = _virtual_accounting_is_active(virtual_names, computation_text)
    mitigation_present = bool(
        all_sinks_recheck or internal_accounting or virtual_accounting
    )  # DET: mitigation-present
    should_report = (
        cap_guard_present
        and donation_derivation_present
        and rate_sink_present
        and not mitigation_present
    )  # DET: final-cbd001-gate

    if not should_report:
        return None

    sink_evidence = [
        {
            "contract": block.contract,
            "function": block.name,
            "line": _line(source, block.start),
        }
        for block in sink_blocks
    ]
    raw_evidence = sorted(
        {blocks_by_key[key].name for key in raw_function_keys if key in blocks_by_key}
    )
    return {
        "id": f"{RULE_ID}-{ordinal:03d}",
        "rule_id": RULE_ID,
        "detector": DETECTOR,
        "vuln_class": "cap-bypassed-by-donation",
        "severity": "HIGH",
        "title": "State-derived cap can be bypassed by donation-inflated accounting",
        "description": RULE_TEXT,
        "file": str(path),
        "contract": contract.name,
        "line": int(cap_sites[0]["line"]),
        "guarded_entry_path": cap_sites,
        "bypassing_donation_path": (
            "unsolicited asset transfer -> raw same-contract balance -> "
            f"{', '.join(raw_evidence)} -> share/rate valuation"
        ),
        "raw_balance_helpers": raw_evidence,
        "rate_consuming_sink": sink_evidence,
        "recognized_mitigation": None,
        "analysis_kind": "lexical-screen",
        "manual_review_required": True,
    }


def _solidity_files(target: Path) -> Iterable[Path]:
    if target.is_file():
        if target.suffix == ".sol":
            yield target
        return
    yield from sorted(path for path in target.rglob("*.sol") if path.is_file())


def analyze(target: Path) -> dict[str, object]:
    findings: list[dict[str, object]] = []
    errors: list[str] = []
    files = list(_solidity_files(target))
    for path in files:
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        clean = _clean_source(source)
        contracts = _contracts(clean)
        for contract in contracts:
            finding = _finding_for_contract(
                path, source, contract, contracts, len(findings) + 1
            )
            if finding is not None:
                findings.append(finding)

    status = (
        "error" if errors else ("review-needed" if findings else "no-pattern-matched")
    )
    return {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "target": str(target),
        "analysis_kind": "lexical-screen",
        "status": status,
        "clean_result_meaning": "no pattern matched",
        "measurements": {"lexical_screen": {"status": "measured"}},
        "summary": {
            "files_scanned": len(files),
            "findings": len(findings),
            "CRITICAL": 0,
            "HIGH": len(findings),
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
        },
        "findings": findings,
        "errors": errors,
    }


def _mutation_probe_results() -> dict[str, bool]:
    masked = _clean_source(
        '/* contract Hidden {} */ string x = "contract AlsoHidden {}"; contract Seen {}'
    )
    return {
        "comment-string-masking": "Hidden" not in masked and "Seen" in masked,
        "guard-regex": _guard_has_syntax("require(assets <= supplyCap);"),
        "guard-comparison": _guard_has_comparison("assets <= supplyCap"),
        "transitive-reachability": "c"
        in _reachable("a", {"a": {"b"}, "b": {"c"}, "c": set()}),
        "sink-public-external": _sink_is_visible("function borrow() external"),
        "sink-return": _sink_returns_value("return shares * rate;"),
        "sink-arithmetic": _sink_has_arithmetic("shares * rate / 1e18"),
        "skip-guarded-sinks": _skip_guarded_sink("entry", {"entry"}, set()),
        "all-sinks-recheck": _all_sinks_recheck([True, True])
        and not _all_sinks_recheck([True, False]),
        "internal-accounting": _internal_accounting_is_active(
            {"poolCash"},
            "require(poolCash + amount <= supplyCap);",
            "return poolCash * 1e18 / totalSupply;",
            "poolCash += amount;",
        ),
        "virtual-accounting": _virtual_accounting_is_active(
            {"virtualAssets", "virtualShares"},
            "return shares * (assets + virtualAssets) / (totalSupply + virtualShares);",
        ),
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity file or directory to scan")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        print(
            json.dumps(
                display_paths({
                    "schema": "openwatch.findings.v1",
                    "detector": DETECTOR,
                    "target": str(target),
                    "analysis_kind": "lexical-screen",
                    "status": "error",
                    "clean_result_meaning": "no pattern matched",
                    "measurements": {"lexical_screen": {"status": "unmeasured"}},
                    "findings": [],
                    "errors": [f"target does not exist: {target}"],
                }, target, args.target),
                indent=2,
                sort_keys=True,
            )
        )
        return 2
    result = analyze(target)
    if result["summary"]["files_scanned"] == 0:
        result["status"] = "error"
        result["errors"].append("no Solidity files found")
    result = display_paths(result, target, args.target)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["errors"] else 0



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
