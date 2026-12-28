#!/usr/bin/env python3
"""Read-only detector for ERC-4626 aggregator NAV donation manipulation."""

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


DETECTOR = "erc4626-aggregator-nav-donation-audit"
VULN_CLASS = "erc4626-aggregator-nav-donation"

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
FUNC_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
NAV_FUNC_RE = re.compile(r"^(?:totalAssets|totalValue|totalAUM|_nav)$")
NAV_CALL_RE = re.compile(r"\b(?:totalAssets|totalValue|totalAUM|_nav)\s*\(", re.I)
VALUATION_READ_RE = re.compile(
    r"\.\s*(?:totalAssets|balanceOf|convertToAssets|previewRedeem|pricePerShare)\s*\(",
    re.I,
)
BALANCE_OF_RE = re.compile(r"\.\s*balanceOf\s*\(", re.I)
SELF_BALANCE_RE = re.compile(r"\.\s*balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)", re.I)
SUM_RE = re.compile(r"(?:\+=|=\s*[^;{}]*\+|return\s+[^;{}]*\+|\.add\s*\()", re.I | re.S)
GUARD_RE = re.compile(
    r"(?:staleness|stale|lastUpdate|updatedAt|heartbeat|deviation|clamp|bound|"
    r"lowerBound|upperBound|\bmin\s*\(|\bmax\s*\(|\bTWAP\b|\btwap\b|\bEMA\b|\bema\b)",
    re.I,
)
DEPOSIT_NAME_RE = re.compile(r"^(?:deposit|mint|depositFor|mintFor|enter|join)$", re.I)
REDEEM_NAME_RE = re.compile(r"^(?:redeem|withdraw|redeemFor|withdrawFor|exit|leave)$", re.I)
SAME_BLOCK_GUARD_RE = re.compile(
    r"(?:nonReentrant|ReentrancyGuard|_entered|locked|mutex|snapshot|checkpoint|cooldown|"
    r"block\s*\.\s*number|lastActionBlock|lastDepositBlock|lastRedeemBlock|sameBlock)",
    re.I,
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
    text: str


@dataclass(frozen=True)
class NavSignal:
    precondition: bool
    donation_countable: bool
    unbounded_or_stale: bool
    line: int
    evidence: str


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def compact(text: str, limit: int = 360) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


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


def extract_loop_blocks(function: FunctionBlock) -> list[LoopBlock]:
    loops: list[LoopBlock] = []
    for match in re.finditer(r"\bfor\s*\(", function.body):
        paren_open = function.body.find("(", match.start())
        paren_close = find_matching_pair(function.body, paren_open, "(", ")")
        if paren_close == -1:
            continue
        cursor = paren_close + 1
        while cursor < len(function.body) and function.body[cursor].isspace():
            cursor += 1
        if cursor < len(function.body) and function.body[cursor] == "{":
            loop_end = find_matching_pair(function.body, cursor, "{", "}")
            if loop_end == -1:
                continue
            relative_end = loop_end + 1
        else:
            semicolon = function.body.find(";", cursor)
            if semicolon == -1:
                continue
            relative_end = semicolon + 1
        absolute_start = function.body_start + match.start()
        absolute_end = function.body_start + relative_end
        loops.append(LoopBlock(start=absolute_start, end=absolute_end, text=function.body[match.start() : relative_end]))
    return loops


def loop_sums_external_valuation(loop: LoopBlock) -> bool:
    return bool(VALUATION_READ_RE.search(loop.text) and SUM_RE.search(loop.text))


def loop_has_donation_countable_mark(loop: LoopBlock) -> bool:
    if not BALANCE_OF_RE.search(loop.text):
        return False
    return not bool(SELF_BALANCE_RE.search(loop.text))


def has_nav_guard(text: str) -> bool:
    return bool(GUARD_RE.search(text))


def analyze_nav_function(function: FunctionBlock, raw_text: str) -> NavSignal:
    loops = extract_loop_blocks(function)
    aggregator_loops = [loop for loop in loops if loop_sums_external_valuation(loop)]
    if not aggregator_loops:
        return NavSignal(False, False, False, line_for(raw_text, function.start), "")

    donation_countable = any(loop_has_donation_countable_mark(loop) for loop in aggregator_loops)
    guarded = has_nav_guard(function.body) or any(has_nav_guard(loop.text) for loop in aggregator_loops)
    first_loop = aggregator_loops[0]
    return NavSignal(
        precondition=True,
        donation_countable=donation_countable,
        unbounded_or_stale=not guarded,
        line=line_for(raw_text, first_loop.start),
        evidence=compact(first_loop.text),
    )


def function_prices_off_nav(function: FunctionBlock) -> bool:
    return bool(NAV_CALL_RE.search(function.body))


def same_block_symmetry(functions: list[FunctionBlock], code: str) -> bool:
    deposit_prices_live_nav = any(
        DEPOSIT_NAME_RE.search(function.name) and function_prices_off_nav(function)
        for function in functions
    )
    redeem_prices_live_nav = any(
        REDEEM_NAME_RE.search(function.name) and function_prices_off_nav(function)
        for function in functions
    )
    guard_absent = not bool(SAME_BLOCK_GUARD_RE.search(code))
    return deposit_prices_live_nav and redeem_prices_live_nav and guard_absent


def reason_for(signal: NavSignal, symmetry: bool) -> str:
    parts = ["aggregator NAV loop sums live component valuations"]
    if signal.donation_countable:
        parts.append("NAV includes a balanceOf(component)-style donation-countable mark")
    if signal.unbounded_or_stale:
        parts.append("sub-valuation path lacks staleness/deviation/clamp/TWAP/EMA bounds")
    if symmetry:
        parts.append("deposit/mint and redeem/withdraw both price from live NAV without same-block guard")
    return "; ".join(parts)


def build_finding(path: Path, signal: NavSignal, symmetry: bool, index: int) -> dict[str, Any]:
    severity = "CRITICAL" if signal.donation_countable and signal.unbounded_or_stale and symmetry else "HIGH"
    return {
        "id": f"ERC4626-AGGREGATOR-NAV-DONATION-{index:03d}",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "severity": severity,
        "title": "ERC-4626 aggregator NAV is donation-countable or unbounded across components",
        "file": str(path),
        "line": signal.line,
        "reason": reason_for(signal, symmetry),
        "evidence": signal.evidence,
        "signals": {
            "aggregator_nav_function": signal.precondition,
            "donation_countable_nav": signal.donation_countable,
            "unbounded_or_stale_subvaluation": signal.unbounded_or_stale,
            "same_block_mint_redeem_symmetry": symmetry,
        },
    }


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(raw_text)
    functions = extract_functions(code)
    symmetry = same_block_symmetry(functions, code)
    findings: list[dict[str, Any]] = []

    for function in functions:
        if not NAV_FUNC_RE.search(function.name):
            continue
        signal = analyze_nav_function(function, raw_text)
        if not signal.precondition:
            continue
        if not (signal.donation_countable or signal.unbounded_or_stale):
            continue
        findings.append(build_finding(path, signal, symmetry, len(findings) + 1))
    return findings


def iter_solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    files: list[Path] = []
    for root, dirs, names in os.walk(target):
        dirs[:] = [
            name for name in dirs
            if name not in {".git", "node_modules", "out", "cache", "artifacts", "broadcast"}
        ]
        for name in names:
            if name.endswith(".sol"):
                files.append(Path(root) / name)
    return sorted(files)


def summarize(findings: list[dict[str, Any]], files_scanned: int) -> dict[str, int]:
    summary = {"files_scanned": files_scanned, "findings": len(findings), "critical": 0, "high": 0, "medium": 0}
    for finding in findings:
        severity = str(finding.get("severity", "")).upper()
        if severity == "CRITICAL":
            summary["critical"] += 1
        elif severity == "HIGH":
            summary["high"] += 1
        elif severity == "MEDIUM":
            summary["medium"] += 1
    return summary


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity .sol file or directory to scan")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        print(json.dumps(display_paths({
            "schema": "openwatch.findings.v1",
            "detector": DETECTOR,
            "status": "error",
            "summary": {"files_scanned": 0, "findings": 0, "critical": 0, "high": 0, "medium": 0},
            "findings": [],
            "errors": [f"target does not exist: {target}"],
        }, target, args.target), indent=2, sort_keys=True))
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

    result: dict[str, Any] = {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "target": str(target),
        "status": "error" if errors else ("review-needed" if findings else "pass"),
        "summary": summarize(findings, len(files)),
        "findings": findings,
        "errors": errors,
    }
    result = display_paths(result, target, args.target)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if not errors else 1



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
