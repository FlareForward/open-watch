#!/usr/bin/env python3
"""Read-only ERC-2771 sender identity desync detector."""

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
from typing import Any, Iterable


SCHEMA = "openwatch.findings.v1"
DETECTOR = "erc2771-msgsender-identity-desync-audit"
VULN_CLASS = "erc2771-sender-identity-desync"

CONTRACT_RE = re.compile(r"\b(?:abstract\s+)?contract\s+([A-Za-z_][A-Za-z0-9_]*)\b(?P<header>[^{};]*)\{", re.S)
BLOCK_RE = re.compile(
    r"\b(?:(function)\s+([A-Za-z_][A-Za-z0-9_]*)|(constructor)|(modifier)\s+([A-Za-z_][A-Za-z0-9_]*)|(receive)|(fallback))\s*\((?P<params>[^)]*)\)(?P<header>[^{;]*)",
    re.S,
)
MSG_SENDER_RE = re.compile(r"\bmsg\s*\.\s*sender\b")


@dataclass
class CodeBlock:
    name: str
    params: str
    header: str
    start: int
    body_start: int
    end: int
    source: str
    body: str


@dataclass
class ContractInfo:
    name: str
    header: str
    bases: set[str]
    start: int
    body_start: int
    end: int
    source: str
    body: str
    blocks: list[CodeBlock]
    forwarder_aware: bool = False


def mask_comments_and_strings(text: str) -> str:
    chars = list(text)
    index = 0
    while index < len(chars):
        char = text[index]
        nxt = text[index + 1] if index + 1 < len(chars) else ""
        if char == "/" and nxt == "/":
            chars[index] = chars[index + 1] = " "
            index += 2
            while index < len(chars) and text[index] != "\n":
                chars[index] = " "
                index += 1
            continue
        if char == "/" and nxt == "*":
            chars[index] = chars[index + 1] = " "
            index += 2
            while index + 1 < len(chars) and not (text[index] == "*" and text[index + 1] == "/"):
                if text[index] != "\n":
                    chars[index] = " "
                index += 1
            if index + 1 < len(chars):
                chars[index] = chars[index + 1] = " "
                index += 2
            continue
        if char in {"'", '"'}:
            quote = char
            chars[index] = " "
            index += 1
            escaped = False
            while index < len(chars):
                current = text[index]
                if current != "\n":
                    chars[index] = " "
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == quote:
                    index += 1
                    break
                index += 1
            continue
        index += 1
    return "".join(chars)


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def find_matching_brace(text: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return -1


def parse_bases(header: str) -> set[str]:
    match = re.search(r"\bis\b(?P<bases>.*)", header, re.S)
    if not match:
        return set()
    bases_text = re.sub(r"\([^)]*\)", " ", match.group("bases"))
    return set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", bases_text))


def extract_blocks(masked: str, start: int, end: int) -> list[CodeBlock]:
    blocks: list[CodeBlock] = []
    region = masked[start:end]
    for match in BLOCK_RE.finditer(region):
        absolute_start = start + match.start()
        brace = masked.find("{", start + match.end(), end)
        semicolon = masked.find(";", start + match.end(), end)
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue
        block_end = find_matching_brace(masked, brace)
        if block_end == -1 or block_end > end:
            continue
        if match.group(2):
            name = match.group(2)
        elif match.group(3):
            name = "constructor"
        elif match.group(5):
            name = f"modifier {match.group(5)}"
        elif match.group(6):
            name = "receive"
        else:
            name = "fallback"
        blocks.append(
            CodeBlock(
                name=name,
                params=match.group("params") or "",
                header=match.group("header") or "",
                start=absolute_start,
                body_start=brace + 1,
                end=block_end + 1,
                source=masked[absolute_start : block_end + 1],
                body=masked[brace + 1 : block_end],
            )
        )
    return blocks


def extract_contracts(masked: str) -> list[ContractInfo]:
    contracts: list[ContractInfo] = []
    for match in CONTRACT_RE.finditer(masked):
        brace = match.end() - 1
        end = find_matching_brace(masked, brace)
        if end == -1:
            continue
        header = match.group("header") or ""
        contracts.append(
            ContractInfo(
                name=match.group(1),
                header=header,
                bases=parse_bases(header),
                start=match.start(),
                body_start=brace + 1,
                end=end + 1,
                source=masked[match.start() : end + 1],
                body=masked[brace + 1 : end],
                blocks=extract_blocks(masked, brace + 1, end),
            )
        )
    return contracts


def mark_forwarder_aware(contracts: list[ContractInfo]) -> None:
    aware_names: set[str] = set()
    for contract in contracts:
        function_names = {block.name for block in contract.blocks}
        direct = (
            "ERC2771Context" in contract.header
            or "_msgSender" in function_names
            or "_msgData" in function_names
            or re.search(r"\b(?:isTrustedForwarder|trustedForwarder)\b", contract.source) is not None
        )
        if direct:
            contract.forwarder_aware = True
            aware_names.add(contract.name)

    changed = True
    while changed:
        changed = False
        for contract in contracts:
            if not contract.forwarder_aware and contract.bases & aware_names:
                contract.forwarder_aware = True
                aware_names.add(contract.name)
                changed = True


def returns_address(block: CodeBlock) -> bool:
    return re.search(r"\breturns\s*\([^)]*\baddress\b", block.header) is not None


def structurally_unwraps_forwarded_sender(block: CodeBlock) -> bool:
    body = block.body
    forwarder_check = re.search(r"\bisTrustedForwarder\s*\(\s*msg\s*\.\s*sender\s*\)", body) is not None
    forwarder_name = r"(?:trustedForwarder|[A-Za-z_][A-Za-z0-9_\.]*trustedForwarder)"
    raw_forwarder_compare = re.search(
        r"(?:msg\s*\.\s*sender\s*(?:==|!=)\s*" + forwarder_name + r"|" + forwarder_name + r"\s*(?:==|!=)\s*msg\s*\.\s*sender)",
        body,
        re.I,
    )
    unpacks_tail = re.search(r"\b(?:calldataload|calldatasize|msg\s*\.\s*data|shr\s*\(|bytes20|assembly)\b", body) is not None
    fallback_raw = re.search(r"\breturn\s+msg\s*\.\s*sender\b|=\s*msg\s*\.\s*sender\b", body) is not None
    return bool((forwarder_check or raw_forwarder_compare) and unpacks_tail and fallback_raw)


def resolver_names_for(contract: ContractInfo) -> set[str]:
    names: set[str] = set()
    if re.search(r"\b_msgSender\s*\(", contract.source) or "ERC2771Context" in contract.header:
        names.add("_msgSender")
    for block in contract.blocks:
        plain_name = block.name.removeprefix("modifier ")
        if plain_name == "_msgSender":
            names.add(plain_name)
            continue
        if returns_address(block) and not block.params.strip() and structurally_unwraps_forwarded_sender(block):
            names.add(plain_name)
            continue
        if returns_address(block) and re.search(r"\breturn\s+_msgSender\s*\(\s*\)", block.body):
            names.add(plain_name)
    return names


def statement_bounds(text: str, offset: int, floor: int, ceiling: int) -> tuple[int, int]:
    left = floor
    for token in (";", "{", "}"):
        candidate = text.rfind(token, floor, offset)
        if candidate != -1:
            left = max(left, candidate + 1)
    right_candidates = [candidate for candidate in (text.find(";", offset, ceiling), text.find("}", offset, ceiling)) if candidate != -1]
    right = min(right_candidates) + 1 if right_candidates else ceiling
    return left, right


def compact(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def call_with_expr(stmt: str, expr_re: str, resolver_names: set[str]) -> bool:
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_\.]*)\s*\(([^;{}]*)\)", re.S)
    ignored = set(resolver_names) | {"require", "assert", "if", "payable", "address", "revert", "return", "isTrustedForwarder"}
    for match in call_re.finditer(stmt):
        call_name = match.group(1).split(".")[-1]
        if call_name in ignored:
            continue
        if re.search(expr_re, match.group(2)):
            return True
    return False


def actor_context_reason(stmt: str, expr_re: str, resolver_names: set[str]) -> str | None:
    if re.search(r"\[[^\]]*" + expr_re + r"[^\]]*\]", stmt, re.S):
        return "account-keyed mapping/index access"
    if re.search(r"\b(?:require|assert|if)\s*\([^;{}]*(?:" + expr_re + r"\s*(?:==|!=)|(?:==|!=)\s*" + expr_re + r")", stmt, re.S):
        return "authorization/account comparison"
    if re.search(r"\bemit\b[^;{}]*" + expr_re, stmt, re.S):
        return "event actor field"
    if re.search(r"(?:payable\s*\(\s*" + expr_re + r"\s*\)|" + expr_re + r")\s*\.\s*(?:transfer|send|call)\b", stmt, re.S):
        return "transfer/refund recipient"
    if call_with_expr(stmt, expr_re, resolver_names):
        return "account argument passed to a call"
    return None


def alias_names(block: CodeBlock, resolver_names: set[str]) -> set[str]:
    if not resolver_names:
        return set()
    resolver_call = r"(?:%s)\s*\(\s*\)" % "|".join(re.escape(name) for name in sorted(resolver_names))
    aliases: set[str] = set()
    for match in re.finditer(
        r"\b(?:address(?:\s+payable)?\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:payable\s*\(\s*)?" + resolver_call,
        block.body,
        re.S,
    ):
        aliases.add(match.group(1))
    return aliases


def block_has_contextual_actor_use(block: CodeBlock, resolver_names: set[str]) -> bool:
    if not resolver_names:
        return False
    resolver_expr = r"(?:%s)\s*\(\s*\)" % "|".join(re.escape(name) for name in sorted(resolver_names))
    search_from = block.body_start
    while True:
        match = re.search(resolver_expr, block.source[search_from - block.start :], re.S)
        if not match:
            break
        absolute = search_from + match.start()
        left, right = statement_bounds(block.source, absolute - block.start, 0, len(block.source))
        stmt = block.source[left:right]
        if actor_context_reason(stmt, resolver_expr, resolver_names):
            return True
        search_from = absolute + 1

    aliases = alias_names(block, resolver_names)
    if aliases:
        alias_expr = r"\b(?:%s)\b" % "|".join(re.escape(name) for name in sorted(aliases))
        for match in re.finditer(alias_expr, block.body):
            absolute = block.body_start + match.start()
            left, right = statement_bounds(block.source, absolute - block.start, 0, len(block.source))
            stmt = block.source[left:right]
            if actor_context_reason(stmt, alias_expr, resolver_names):
                return True
    return False


def is_forwarder_mechanism(stmt: str, function_name: str, resolver_names: set[str]) -> bool:
    plain_name = function_name.removeprefix("modifier ")
    if plain_name in resolver_names or plain_name == "isTrustedForwarder":
        return True
    normalized = compact(stmt)
    mechanism_patterns = [
        r"\bisTrustedForwarder\s*\(\s*msg\s*\.\s*sender\s*\)",
        r"\bmsg\s*\.\s*sender\s*(?:==|!=)\s*(?:trustedForwarder|[A-Za-z_][A-Za-z0-9_\.]*trustedForwarder)\b",
        r"\b(?:trustedForwarder|[A-Za-z_][A-Za-z0-9_\.]*trustedForwarder)\b\s*(?:==|!=)\s*msg\s*\.\s*sender\b",
    ]
    raw_count = len(MSG_SENDER_RE.findall(normalized))
    covered = sum(1 for pattern in mechanism_patterns if re.search(pattern, normalized, re.I))
    return raw_count > 0 and covered >= raw_count


def raw_actor_reason(stmt: str, function_name: str, resolver_names: set[str]) -> str | None:
    if is_forwarder_mechanism(stmt, function_name, resolver_names):
        return None
    return actor_context_reason(stmt, r"msg\s*\.\s*sender", resolver_names)


def contextual_actor_present(contract: ContractInfo, resolver_names: set[str]) -> bool:
    return any(block_has_contextual_actor_use(block, resolver_names) for block in contract.blocks)


def scan_contract(path: Path, raw: str, contract: ContractInfo) -> list[dict[str, object]]:
    if not contract.forwarder_aware:
        return []
    resolver_names = resolver_names_for(contract)
    if not contextual_actor_present(contract, resolver_names):
        return []

    resolver_label = ", ".join(f"{name}()" for name in sorted(resolver_names)) or "contextual sender resolver"
    findings: list[dict[str, object]] = []
    seen: set[tuple[str, int, str]] = set()

    for block in contract.blocks:
        for match in MSG_SENDER_RE.finditer(block.source):
            absolute = block.start + match.start()
            left, right = statement_bounds(block.source, match.start(), 0, len(block.source))
            stmt = block.source[left:right]
            reason_kind = raw_actor_reason(stmt, block.name, resolver_names)
            if not reason_kind:
                continue
            line = line_for(raw, absolute)
            site = f"{path.resolve()}:{line}:{contract.name}:{block.name}"
            key = (VULN_CLASS, line, site)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "file": str(path.resolve()),
                    "site": site,
                    "rule": VULN_CLASS,
                    "contract": contract.name,
                    "function": block.name,
                    "line": line,
                    "severity": "high",
                    "vuln_class": VULN_CLASS,
                    "reason": (
                        f"mixed-resolution actor context: this raw msg.sender is used as {reason_kind} while "
                        f"the same forwarder-aware contract also uses {resolver_label} for actor logic; "
                        "forwarded calls bind raw msg.sender to the forwarder instead of the logical account"
                    ),
                }
            )
    return findings


def scan_file(path: Path) -> tuple[list[dict[str, object]], list[str]]:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
        masked = mask_comments_and_strings(raw)
        contracts = extract_contracts(masked)
        mark_forwarder_aware(contracts)
        findings: list[dict[str, object]] = []
        for contract in contracts:
            findings.extend(scan_contract(path, raw, contract))
        return findings, []
    except Exception as exc:
        return [], [f"{path.resolve()}: {exc}"]


def iter_solidity(target: Path) -> Iterable[Path]:
    if target.is_file():
        if target.suffix == ".sol":
            yield target
        return
    if not target.is_dir():
        return
    skip_dirs = {".git", "node_modules", "out", "cache", "lib"}
    for root, dirs, files in os.walk(target):
        dirs[:] = [name for name in dirs if name not in skip_dirs]
        for filename in files:
            if filename.endswith(".sol"):
                yield Path(root) / filename


def validate_report_path(raw_path: str) -> Path:
    report_path = Path(raw_path).expanduser().resolve()
    if report_path.exists() and report_path.is_dir():
        raise ValueError("--report path must be a file path")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    return report_path


def summarize(findings: list[dict[str, object]], files_scanned: int, errors: list[str]) -> dict[str, int]:
    summary = {
        "files_scanned": files_scanned,
        "findings": len(findings),
        "errors": len(errors),
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
    }
    for finding in findings:
        severity = str(finding.get("severity", "")).upper()
        if severity in summary:
            summary[severity] += 1
    return summary


def analyze(target: Path) -> dict[str, Any]:
    if not target.exists():
        errors = [f"target does not exist: {target}"]
        return {
            "schema": SCHEMA,
            "detector": {"id": DETECTOR, "substrate": "regex-heuristic", "class": VULN_CLASS},
            "target": str(target),
            "status": "error",
            "summary": summarize([], 0, errors),
            "findings": [],
            "errors": errors,
            "metadata": {
                "vuln_class": VULN_CLASS,
                "dedup_key": ["rule", "site"],
                "legacy_cli_shape": "top-level findings array",
            },
        }

    files = list(iter_solidity(target))
    findings: list[dict[str, object]] = []
    errors: list[str] = []
    if not files:
        errors.append("no Solidity files found")
    for path in files:
        file_findings, file_errors = scan_file(path)
        findings.extend(file_findings)
        errors.extend(file_errors)

    return {
        "schema": SCHEMA,
        "detector": {"id": DETECTOR, "substrate": "regex-heuristic", "class": VULN_CLASS},
        "target": str(target),
        "status": "error" if errors else ("review-needed" if findings else "pass"),
        "summary": summarize(findings, len(files), errors),
        "findings": findings,
        "errors": errors,
        "metadata": {
            "vuln_class": VULN_CLASS,
            "dedup_key": ["rule", "site"],
            "legacy_cli_shape": "top-level findings array",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument("--json", action="store_true", help="Print the JSON findings array")
    parser.add_argument("--report", help="Write the JSON findings array to this path")
    parser.add_argument("--enforce", action="store_true", help="Exit nonzero for findings or scan errors")
    args = parser.parse_args()

    target = Path(args.target).expanduser().resolve()
    result = display_paths(analyze(target), target, args.target)
    payload = json.dumps(result, indent=2, sort_keys=True)
    if args.report:
        try:
            report_path = validate_report_path(args.report)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        report_path.write_text(payload + "\n", encoding="utf-8")

    print(payload)
    if not args.enforce:
        return 0
    if result["status"] == "error":
        return 2
    return 1 if result["findings"] else 0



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
