#!/usr/bin/env python3
"""Read-only detector for basket/index vault zero-cost remint bugs."""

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


DETECTOR = "basket-vault-zero-cost-remint-audit"
VULN_CLASS = "basket-vault-zero-cost-remint"

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
FUNC_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
MINT_PATH_NAME_RE = re.compile(
    r"^(?:mint|deposit|join|enter|issue|mintFor|depositFor|joinPool|joinIndex|mintIndex)$",
    re.I,
)
TRANSFER_CALL_RE = re.compile(r"\b(?:safeTransferFrom|transferFrom)\s*\((?P<args>[^;{}]*)\)", re.S)
ISSUE_CALL_RE = re.compile(r"\b(?:_mint|_issue[A-Za-z0-9_]*|_mintShares|mintShares)\s*\(", re.I)
IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
ASSIGNMENT_RE = re.compile(
    r"(?:(?:uint(?:256|128|96|64|32|16|8)?|int(?:256|128|96|64|32|16|8)?)\s+)?"
    r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<expr>[^;{}]+);",
    re.S,
)
SUPPLY_DIVISOR_RE = re.compile(
    r"/\s*\(?\s*(?:totalSupply\s*(?:\(\s*\))?|_?totalSupply\b|supply\b|_?supply\b)",
    re.I,
)
AMOUNT_TERM_RE = re.compile(
    r"\b(?:amount|shares?|quantity|qty|units?|mintAmount|issueAmount|joinAmount)\b",
    re.I,
)
BALANCEISH_RE = re.compile(
    r"(?:\bbalanceOf\s*\(|\b[A-Za-z0-9_]*[Bb]alance[A-Za-z0-9_]*\b|"
    r"\b[A-Za-z0-9_]*[Rr]eserve[A-Za-z0-9_]*\b|"
    r"\b[A-Za-z0-9_]*[Hh]olding[A-Za-z0-9_]*\b|"
    r"\b[A-Za-z0-9_]*[Bb]acking[A-Za-z0-9_]*\b|"
    r"\bbal\b|\binventory\b|\bcollateral\b|\bunderlyings?\b|\bassets?\b|"
    r"\bcomponent[A-Za-z0-9_]*\b)",
    re.I,
)
LOOP_INDEX_RE = re.compile(r"\[[^\]]+\]|\.\s*length\b", re.S)
REQUIRE_CALL_RE = re.compile(r"\brequire\s*\((?P<args>[^;{}]*)\)", re.S)
SUPPLY_TOKEN_RE = re.compile(r"\b(?:totalSupply\s*(?:\(\s*\))?|_?totalSupply|supply|_?supply)\b", re.I)
SOLVENCY_GUARD_RE = re.compile(
    r"(?:solvenc|solvent|min(?:imum)?(?:Backing|Liquidity|Basket|Reserve|Assets)|"
    r"backingInvariant|_checkBacking|_ensureBacked|_requireBacked|_checkSolvency|"
    r"_requireSolvent|assertBacked|assertSolvent)",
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
EXCLUDED_FILE_RE = re.compile(
    r"(?:manifest|lockfile|package-lock|yarn-lock|hash[-_]?manifest|checksums?|hashes?)",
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
class RequiredAmount:
    name: str
    expr: str
    statement: str
    start: int
    end: int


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
        loops.append(LoopBlock(absolute_start, absolute_end, function.body[match.start() : relative_end]))
    return loops


def function_param_names(function: FunctionBlock) -> set[str]:
    header = function.source[: function.source.find("{")]
    open_paren = header.find("(")
    if open_paren == -1:
        return set()
    close_paren = find_matching_pair(header, open_paren, "(", ")")
    if close_paren == -1:
        return set()
    names: set[str] = set()
    for part in header[open_paren + 1 : close_paren].split(","):
        tokens = IDENT_RE.findall(part)
        if tokens:
            names.add(tokens[-1])  # last identifier in a param decl is its name
    return names


# Solidity globals/members that are NOT a mint-amount even when they appear in the
# cost expression, excluded so `msg.sender` and similar values cannot masquerade as the amount term.
AMOUNT_NOISE_IDENTS = frozenset(
    {"msg", "sender", "value", "data", "this", "address", "tx", "origin", "block",
     "timestamp", "number", "gas", "gasleft", "now", "uint256", "uint", "int256"}
)


def amount_term_ok(expr: str, param_names: set[str]) -> bool:
    # The multiplier in `balance * X / supply` is the mint AMOUNT. Its name is not
    # fixed (amount/shares/quantaOut/mintQty/out/...), so instead of a hardcoded name
    # list we accept it when: it matches the common-name hint, OR the multiplier
    # identifier is a function parameter. The mint amount is virtually always a
    # parameter, and that structural link is name-agnostic without the false positives
    # that a loose "flows to _mint" text match invites (e.g. msg.sender in _mint args).
    if AMOUNT_TERM_RE.search(expr):
        return True
    for ident in set(IDENT_RE.findall(expr)):
        if ident in AMOUNT_NOISE_IDENTS or ident in ("totalSupply", "supply"):
            continue
        if BALANCEISH_RE.search(ident):
            continue
        if ident in param_names:
            return True
    return False


def has_proportional_supply_cost(expr: str) -> bool:
    return (
        "*" in expr
        and bool(SUPPLY_DIVISOR_RE.search(expr))
        and bool(BALANCEISH_RE.search(expr))
    )


def extract_required_amounts(
    function: FunctionBlock, param_names: set[str]
) -> list[RequiredAmount]:
    required: list[RequiredAmount] = []
    for match in ASSIGNMENT_RE.finditer(function.body):
        expr = match.group("expr")
        if not has_proportional_supply_cost(expr):
            continue
        if not amount_term_ok(expr, param_names):
            continue
        required.append(
            RequiredAmount(
                name=match.group("var"),
                expr=expr,
                statement=match.group(0),
                start=function.body_start + match.start(),
                end=function.body_start + match.end(),
            )
        )
    return required


def word_in_text(name: str, text: str) -> bool:
    return bool(re.search(rf"\b{re.escape(name)}\b", text))


def transfer_call_offsets(function: FunctionBlock, required_name: str) -> list[int]:
    offsets: list[int] = []
    for match in TRANSFER_CALL_RE.finditer(function.body):
        if word_in_text(required_name, match.group("args")):
            offsets.append(function.body_start + match.start())
    return offsets


def issue_call_offsets(function: FunctionBlock) -> list[int]:
    return [function.body_start + match.start() for match in ISSUE_CALL_RE.finditer(function.body)]


def require_args(function: FunctionBlock) -> list[str]:
    return [match.group("args") for match in REQUIRE_CALL_RE.finditer(function.body)]


def has_required_positive_guard(function: FunctionBlock, required_name: str) -> bool:
    name = re.escape(required_name)
    positive_patterns = [
        rf"\b{name}\b\s*>\s*0\b",
        rf"\b{name}\b\s*>=\s*1\b",
        rf"0\b\s*<\s*\b{name}\b",
        rf"1\b\s*<=\s*\b{name}\b",
        rf"\b{name}\b\s*!=\s*0\b",
    ]
    for args in require_args(function):
        if any(re.search(pattern, args) for pattern in positive_patterns):
            return True

    zero_reject_re = re.compile(
        rf"\bif\s*\(\s*(?:\b{name}\b\s*(?:==|<=)\s*0\b|0\b\s*(?:==|>=)\s*\b{name}\b)\s*\)"
        r"\s*(?:\{?\s*)?(?:revert\b|throw\b)",
        re.S,
    )
    return bool(zero_reject_re.search(function.body))


def has_supply_floor_guard(function: FunctionBlock) -> bool:
    for args in require_args(function):
        if not SUPPLY_TOKEN_RE.search(args):
            continue
        if re.search(r"(?:>=|>|!=)\s*(?:0\b|1\b|MIN[A-Z0-9_]*|[A-Z0-9_]*MIN[A-Z0-9_]*)", args):
            return True
        if re.search(r"(?:MIN[A-Z0-9_]*|[A-Z0-9_]*MIN[A-Z0-9_]*)\s*(?:<=|<)\s*", args):
            return True
    return False


def has_backing_or_solvency_guard(function: FunctionBlock) -> bool:
    if SOLVENCY_GUARD_RE.search(function.source):
        return True
    for args in require_args(function):
        if re.search(r"\b(?:assets?|backing|reserves?|holdings?)\b[^;{}]*(?:>=|>)\s*[^;{}]*(?:supply|totalSupply)", args, re.I):
            return True
    return False


def has_any_guard(function: FunctionBlock, required_name: str) -> bool:
    return (
        has_required_positive_guard(function, required_name)
        or has_supply_floor_guard(function)
        or has_backing_or_solvency_guard(function)
    )


def enclosing_loop(function: FunctionBlock, required: RequiredAmount) -> LoopBlock | None:
    for loop in extract_loop_blocks(function):
        if loop.start <= required.start <= loop.end:
            return loop
    return None


def is_multi_asset_loop(loop: LoopBlock, required_name: str) -> bool:
    return (
        bool(LOOP_INDEX_RE.search(loop.text))
        and bool(TRANSFER_CALL_RE.search(loop.text))
        and word_in_text(required_name, loop.text)
    )


def build_finding(
    path: Path,
    raw_text: str,
    function: FunctionBlock,
    required: RequiredAmount,
    multi_asset_loop: bool,
    mint_named: bool,
    index: int,
) -> dict[str, Any]:
    severity = "CRITICAL" if multi_asset_loop else "HIGH"
    return {
        "id": f"BASKET-ZERO-COST-REMINT-{index:03d}",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "severity": severity,
        "title": "Basket/index vault mint path can remint shares after per-leg costs round to zero",
        "file": str(path),
        "line": line_for(raw_text, required.start),
        "function": function.name,
        "reason": (
            "proportional required-amount math divides a balance/backing value by supply, "
            "transfers that computed amount, then issues shares without a per-leg positive "
            "amount, minimum-supply, or solvency/backing guard"
        ),
        "evidence": compact(required.statement),
        "signals": {
            "proportional_supply_division": True,
            "required_amount": required.name,
            "transfer_from_required_amount": True,
            "share_issuance_after_transfer": True,
            "missing_required_positive_guard": True,
            "missing_min_supply_or_solvency_guard": True,
            "multi_asset_loop": multi_asset_loop,
            "mint_named_function": mint_named,
        },
    }


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(raw_text)
    findings: list[dict[str, Any]] = []

    for function in extract_functions(code):
        # The share-issuance call (_mint/_issue) is the real "this function mints
        # shares" signal. A basket/index vault's mint path is NOT required to be
        # named mint/deposit/join. Subscribe, buy, invest, and contribute are all
        # common, so the function name is a non-gating hint, never a hard filter.
        # (Regression: PortfolioPool.subscribe was missed when the name was a gate.)
        issues = issue_call_offsets(function)
        if not issues:
            continue
        mint_named = bool(MINT_PATH_NAME_RE.search(function.name))
        param_names = function_param_names(function)
        for required in extract_required_amounts(function, param_names):
            transfers = transfer_call_offsets(function, required.name)
            if not transfers:
                continue
            if not any(issue > min(transfers) and issue > required.end for issue in issues):
                continue
            if has_any_guard(function, required.name):
                continue
            loop = enclosing_loop(function, required)
            multi_asset_loop = bool(loop and is_multi_asset_loop(loop, required.name))
            findings.append(build_finding(path, raw_text, function, required, multi_asset_loop, mint_named, len(findings) + 1))
    return findings


def is_source_file(path: Path) -> bool:
    if path.suffix != ".sol":
        return False
    return not bool(EXCLUDED_FILE_RE.search(path.name))


def iter_solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if is_source_file(target) else []
    files: list[Path] = []
    for root, dirs, names in os.walk(target):
        dirs[:] = [name for name in dirs if name not in EXCLUDED_DIRS]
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
        "by_severity": by_severity,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?", help="Solidity .sol file to scan")
    parser.add_argument("--repo", help="Repository or directory to scan recursively for .sol files")
    args = parser.parse_args(argv)
    if bool(args.target) == bool(args.repo):
        parser.error("provide exactly one positional <path.sol> or --repo DIR")
    return args


def emit_result(target: Path, typed_target: str, mode: str, findings: list[dict[str, Any]], files_scanned: int, errors: list[str]) -> int:
    result: dict[str, Any] = {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "target": str(target),
        "mode": mode,
        "status": "error" if errors else ("review-needed" if findings else "pass"),
        "summary": summarize(findings, files_scanned),
        "findings": findings,
        "errors": errors,
    }
    print(json.dumps(display_paths(result, target, typed_target), indent=2, sort_keys=True))
    return 0 if not errors else 1


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    mode = "repo" if args.repo else "file"
    target_arg = args.repo if args.repo else args.target
    target = Path(str(target_arg)).expanduser().resolve()

    if not target.exists():
        return emit_result(target, str(target_arg), mode, [], 0, [f"target does not exist: {target}"]) or 2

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

    return emit_result(target, str(target_arg), mode, findings, len(files), errors)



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
