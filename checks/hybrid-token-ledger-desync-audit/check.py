#!/usr/bin/env python3
"""Find incomplete reconciliation in hybrid fungible and token-ID ledgers."""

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
from typing import Any


SCHEMA = "openwatch.findings.v1"
DETECTOR = "hybrid-token-ledger-desync-audit"
VULN_CLASS = "hybrid-token-ledger-desync"
EXCLUDED_DIRS = {".git", "artifacts", "broadcast", "cache", "node_modules", "out"}

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.MULTILINE,
)
CONTRACT_RE = re.compile(r"\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)[^;{]*\{")
BLOCK_RE = re.compile(r"\b(function|modifier)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")


@dataclass(frozen=True)
class CodeBlock:
    kind: str
    name: str
    header: str
    body: str
    start: int
    line: int


@dataclass(frozen=True)
class Site:
    file: str
    line: int
    contract: str
    function: str
    evidence: str


@dataclass
class LedgerModel:
    fungible: set[str] = field(default_factory=set)
    owner_map: set[str] = field(default_factory=set)
    owner_set: set[str] = field(default_factory=set)
    owner_index: set[str] = field(default_factory=set)
    token_pool: set[str] = field(default_factory=set)

    @property
    def hybrid_candidate(self) -> bool:
        return bool(self.fungible and (self.owner_map or self.owner_set or self.owner_index))


@dataclass
class Summary:
    block: CodeBlock
    calls: set[str] = field(default_factory=set)
    fungible_sites: list[Site] = field(default_factory=list)
    nft_sites: list[Site] = field(default_factory=list)
    owner_check_sites: list[Site] = field(default_factory=list)
    pool_sites: list[Site] = field(default_factory=list)
    owner_map_assign: bool = False
    owner_map_delete: bool = False
    owner_set_assign: bool = False
    owner_set_delete: bool = False
    owner_index_assign: bool = False
    owner_index_delete: bool = False

    @property
    def writes_fungible(self) -> bool:
        return bool(self.fungible_sites)

    @property
    def writes_nft(self) -> bool:
        return bool(self.nft_sites)

    @property
    def complete_nft_reconciliation(self) -> bool:
        return all(
            (
                self.owner_map_assign,
                self.owner_map_delete,
                self.owner_set_assign,
                self.owner_set_delete,
                self.owner_index_assign,
                self.owner_index_delete,
            )
        )


def clean_source(source: str) -> str:
    def replace(match: re.Match[str]) -> str:
        return "".join("\n" if char == "\n" else " " for char in match.group(0))

    return COMMENT_OR_STRING_RE.sub(replace, source)


def matching_brace(source: str, opening: int) -> int | None:
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return None


def contract_blocks(source: str) -> list[tuple[str, int, str]]:
    blocks: list[tuple[str, int, str]] = []
    for match in CONTRACT_RE.finditer(source):
        opening = source.find("{", match.start())
        closing = matching_brace(source, opening)
        if closing is not None:
            blocks.append((match.group(1), opening + 1, source[opening + 1 : closing]))
    return blocks


def code_blocks(contract_body: str, contract_offset: int, full_source: str) -> list[CodeBlock]:
    blocks: list[CodeBlock] = []
    for match in BLOCK_RE.finditer(contract_body):
        opening = contract_body.find("{", match.end())
        semicolon = contract_body.find(";", match.end())
        if opening < 0 or (semicolon >= 0 and semicolon < opening):
            continue
        closing = matching_brace(contract_body, opening)
        if closing is None:
            continue
        absolute = contract_offset + match.start()
        blocks.append(
            CodeBlock(
                kind=match.group(1),
                name=match.group(2),
                header=contract_body[match.start() : opening],
                body=contract_body[opening + 1 : closing],
                start=absolute,
                line=full_source.count("\n", 0, absolute) + 1,
            )
        )
    return blocks


def declaration_names(body: str, key: str, value: str) -> set[str]:
    pattern = re.compile(
        rf"\bmapping\s*\(\s*{key}\s*=>\s*{value}\s*\)\s*"
        r"(?:(?:public|private|internal|external)\s+)*([A-Za-z_][A-Za-z0-9_]*)\b"
    )
    return {match.group(1) for match in pattern.finditer(body)}


def classify_ledgers(body: str) -> LedgerModel:
    uint_type = r"uint(?:8|16|32|64|96|128|160|192|224|256)?"
    model = LedgerModel(
        fungible=declaration_names(body, "address", uint_type),
        owner_map=declaration_names(body, uint_type, "address"),
        owner_set=declaration_names(body, "address", rf"{uint_type}\s*\[\s*\]"),
        owner_index=declaration_names(body, uint_type, uint_type),
    )
    array_re = re.compile(
        rf"\b{uint_type}\s*\[\s*\]\s*"
        r"(?:(?:public|private|internal|external)\s+)*([A-Za-z_][A-Za-z0-9_]*)\b"
    )
    model.token_pool = {match.group(1) for match in array_re.finditer(body)}
    return model


def line_for(source: str, absolute: int) -> int:
    return source.count("\n", 0, absolute) + 1


def mutation_sites(
    source: str,
    contract: str,
    block: CodeBlock,
    names: set[str],
    path: Path,
) -> list[Site]:
    sites: list[Site] = []
    for name in sorted(names):
        pattern = re.compile(
            rf"(?:\bdelete\s+)?\b{re.escape(name)}\s*\[[^;\n]+?\]"
            r"(?:\s*\[[^;\n]+?\])?\s*"
            r"(?:\+\+|--|\+=|-=|\*=|/=|(?<![=!<>])=(?!=)|\.\s*(?:push|pop)\s*\()"
        )
        for match in pattern.finditer(block.body):
            absolute = block.start + len(block.header) + 1 + match.start()
            sites.append(
                Site(
                    str(path),
                    line_for(source, absolute),
                    contract,
                    block.name,
                    " ".join(match.group(0).split()),
                )
            )
    return sorted(sites, key=lambda site: (site.line, site.evidence))


def has_assignment(body: str, names: set[str]) -> bool:
    return any(
        re.search(
            rf"\b{re.escape(name)}\s*\[[^;]+?\]\s*"
            r"(?:\+\+|--|\+=|-=|\*=|/=|(?<![=!<>])=(?!=)|\.\s*push\s*\()",
            body,
        )
        for name in names
    )


def has_delete(body: str, names: set[str]) -> bool:
    return any(
        re.search(rf"(?:\bdelete\s+\b{re.escape(name)}\s*\[|\b{re.escape(name)}\s*\[[^;]+?\]\.\s*pop\s*\()", body)
        for name in names
    )


def summarize_block(
    source: str,
    path: Path,
    contract: str,
    block: CodeBlock,
    model: LedgerModel,
) -> Summary:
    summary = Summary(block=block)
    summary.calls = {match.group(1) for match in CALL_RE.finditer(block.body)}
    summary.fungible_sites = mutation_sites(source, contract, block, model.fungible, path)
    summary.nft_sites = mutation_sites(
        source, contract, block, model.owner_map | model.owner_set | model.owner_index, path
    )
    summary.pool_sites = mutation_sites(source, contract, block, model.token_pool, path)
    summary.owner_map_assign = has_assignment(block.body, model.owner_map)
    summary.owner_map_delete = has_delete(block.body, model.owner_map)
    summary.owner_set_assign = has_assignment(block.body, model.owner_set)
    summary.owner_set_delete = has_delete(block.body, model.owner_set)
    summary.owner_index_assign = has_assignment(block.body, model.owner_index)
    summary.owner_index_delete = has_delete(block.body, model.owner_index)
    for name in sorted(model.owner_map | model.owner_set | model.owner_index):
        for match in re.finditer(rf"\b(?:require|assert)\s*\([^;]*\b{re.escape(name)}\s*\[", block.body):
            absolute = block.start + len(block.header) + 1 + match.start()
            summary.owner_check_sites.append(
                Site(str(path), line_for(source, absolute), contract, block.name, "ownership ledger check")
            )
    return summary


def merge_summary(target: Summary, source: Summary) -> None:
    target.fungible_sites.extend(source.fungible_sites)
    target.nft_sites.extend(source.nft_sites)
    target.owner_check_sites.extend(source.owner_check_sites)
    target.pool_sites.extend(source.pool_sites)
    target.owner_map_assign |= source.owner_map_assign
    target.owner_map_delete |= source.owner_map_delete
    target.owner_set_assign |= source.owner_set_assign
    target.owner_set_delete |= source.owner_set_delete
    target.owner_index_assign |= source.owner_index_assign
    target.owner_index_delete |= source.owner_index_delete


def reachable_summary(name: str, summaries: dict[str, Summary], active: set[str] | None = None) -> Summary:
    active = set() if active is None else set(active)
    original = summaries[name]
    combined = Summary(block=original.block)
    merge_summary(combined, original)
    if name in active:
        return combined
    active.add(name)
    for callee in sorted(original.calls):
        if callee in summaries and callee not in active:
            merge_summary(combined, reachable_summary(callee, summaries, active))
    return combined


def finding(rule: str, severity: str, title: str, site: Site, reason: str) -> dict[str, Any]:
    return {
        "id": "HYB-LEDGER-DESYNC-000",
        "rule": rule,
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "severity": severity,
        "title": title,
        "file": site.file,
        "line": site.line,
        "contract": site.contract,
        "function": site.function,
        "evidence": site.evidence,
        "reason": reason,
        "notes": "Confirm the reachable call graph and whole-token threshold behavior manually.",
        "signals": ["source-ledger-write", "incomplete-reconciliation"],
    }


def findings_for_summary(summary: Summary) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if summary.writes_fungible and not summary.complete_nft_reconciliation:
        found.append(
            finding(
                "HYB-001-FUNGIBLE-WRITE-WITHOUT-COMPLETE-NFT-RECONCILIATION",
                "HIGH",
                "Fungible balance mutation lacks complete token-ID reconciliation",
                summary.fungible_sites[0],
                "An externally reachable fungible ledger write does not reach both assignment and clearing for the owner, owned-set, and owned-index ledgers.",
            )
        )
    if summary.owner_check_sites and summary.writes_fungible and not summary.complete_nft_reconciliation:
        found.append(
            finding(
                "HYB-002-OWNER-CHECK-DRIVES-OPPOSITE-LEDGER-MUTATION",
                "CRITICAL",
                "Ownership check drives an unreconciled fungible mutation",
                summary.fungible_sites[0],
                "The path checks a token-ID ownership ledger and then changes the fungible ledger without complete token-ID reconciliation.",
            )
        )
    if summary.pool_sites and not (
        summary.owner_map_delete and summary.owner_set_delete and summary.owner_index_delete
    ):
        push_site = next((site for site in summary.pool_sites if ".push" in site.evidence), None)
        if push_site is not None:
            found.append(
                finding(
                    "HYB-003-RECYCLED-ID-WITHOUT-STALE-OWNER-CLEAR",
                    "CRITICAL",
                    "Recycled token ID can retain stale ownership state",
                    push_site,
                    "A token ID is pushed into a reuse pool without clearing every tracked ownership representation.",
                )
            )
    if summary.writes_nft and not summary.writes_fungible and not summary.complete_nft_reconciliation:
        found.append(
            finding(
                "HYB-004-NFT-LEDGER-WRITE-WITHOUT-FUNGIBLE-RECONCILIATION",
                "HIGH",
                "Token-ID mutation lacks fungible reconciliation",
                summary.nft_sites[0],
                "An externally reachable token-ID ledger write does not also reconcile the fungible balance ledger.",
            )
        )
    return found


def scan_file(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    source = path.read_text(encoding="utf-8", errors="replace")
    clean = clean_source(source)
    contracts = contract_blocks(clean)
    if re.search(r"\bcontract\s+[A-Za-z_]", clean) and not contracts:
        return [], [], [f"{path}: unbalanced contract braces"]
    all_findings: list[dict[str, Any]] = []
    classifications: list[dict[str, Any]] = []
    for contract, offset, body in contracts:
        model = classify_ledgers(body)
        blocks = code_blocks(body, offset, source)
        summaries = {
            block.name: summarize_block(source, path, contract, block, model) for block in blocks
        }
        classifications.append(
            {
                "contract": contract,
                "hybrid_candidate": model.hybrid_candidate,
                "fungible_ledgers": sorted(model.fungible),
                "owner_ledgers": sorted(model.owner_map),
                "owned_set_ledgers": sorted(model.owner_set),
                "owned_index_ledgers": sorted(model.owner_index),
                "token_pools": sorted(model.token_pool),
            }
        )
        if not model.hybrid_candidate:
            continue
        for block in blocks:
            if block.kind != "function" or not re.search(r"\b(?:external|public)\b", block.header):
                continue
            all_findings.extend(findings_for_summary(reachable_summary(block.name, summaries)))
    seen: set[tuple[str, str, int]] = set()
    unique: list[dict[str, Any]] = []
    for item in all_findings:
        key = (str(item["rule"]), str(item["file"]), int(item["line"]))
        if key in seen:
            continue
        seen.add(key)
        item["id"] = f"HYB-LEDGER-DESYNC-{len(unique) + 1:03d}"
        unique.append(item)
    return unique, classifications, []


def solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    return sorted(
        path
        for path in target.rglob("*.sol")
        if path.is_file() and not any(part in EXCLUDED_DIRS for part in path.parts)
    )


def analyze(target: Path) -> dict[str, Any]:
    files = solidity_files(target)
    findings: list[dict[str, Any]] = []
    classifications: list[dict[str, Any]] = []
    errors: list[str] = []
    if not files:
        errors.append("no Solidity files found")
    for path in files:
        try:
            file_findings, contracts, file_errors = scan_file(path)
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        findings.extend(file_findings)
        classifications.append({"file": str(path), "contracts": contracts})
        errors.extend(file_errors)
    return {
        "schema": SCHEMA,
        "detector": DETECTOR,
        "target": str(target),
        "status": "review-needed" if findings else ("error" if errors else "pass"),
        "summary": {"files_scanned": len(files), "findings": len(findings)},
        "findings": findings,
        "errors": errors,
        "metadata": {
            "substrate": "standard-library-source-structure",
            "classification": classifications,
            "findings_are_defects_only": True,
            "dedup_key": ["rule", "file", "line"],
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument("--solc-version", help="Accepted for command compatibility; no compiler is run")
    parser.add_argument("--include-none", action="store_true", help="Accepted for command compatibility")
    args = parser.parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        result = {
            "schema": SCHEMA,
            "detector": DETECTOR,
            "status": "error",
            "summary": {"files_scanned": 0, "findings": 0},
            "findings": [],
            "errors": [f"target does not exist: {target}"],
        }
        print(json.dumps(display_paths(result, target, args.target), indent=2, sort_keys=True))
        return 2
    result = analyze(target)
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
