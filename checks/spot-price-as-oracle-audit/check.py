#!/usr/bin/env python3
"""Detect manipulable pool spot values used in value-bearing Solidity paths."""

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


SCHEMA = "openwatch.findings.v1"
DETECTOR_ID = "spot-price-as-oracle-audit"
SOURCE_CALLS = ("getReserves", "slot0", "getAmountsOut", "getAmountOut", "balanceOf")
ROUTER_FUNCTIONS = {
    "_addLiquidity",
    "quote",
    "getAmountOut",
    "getAmountsOut",
    "swapExactETHForTokens",
    "swapETHForExactTokens",
}
VALUE_CALL_RE = re.compile(
    r"\b(?:transfer|transferFrom|safeTransfer|safeTransferFrom|mint|_mint|borrow|"
    r"liquidate|redeem|withdraw)\s*\("
)
GUARD_RE = re.compile(
    r"\b(?:observe|consult|latestRoundData|getRoundData|price[01]CumulativeLast)\s*\("
    r"|\b(?:chainlink|aggregatorv3|twap)\b",
    re.IGNORECASE,
)
ASSIGN_RE = re.compile(
    r"(?:\b[A-Za-z_][A-Za-z0-9_]*(?:\s+memory)?\s+)?"
    r"(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<rhs>[^;]+);",
    re.DOTALL,
)
TUPLE_SOURCE_RE = re.compile(
    r"\((?P<lhs>[^;]+?)\)\s*=\s*[^;]*\."
    r"(?P<kind>getReserves|slot0|getAmountsOut|getAmountOut)\s*\([^;]*\)\s*;",
    re.DOTALL,
)
DIRECT_SOURCE_RE = re.compile(
    r"(?:\b[A-Za-z_][A-Za-z0-9_]*(?:\s+memory)?\s+)?"
    r"(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^;]*\."
    r"(?P<kind>getReserves|slot0|getAmountsOut|getAmountOut)\s*\([^;]*\)\s*;",
    re.DOTALL,
)


@dataclass
class Function:
    contract: str
    name: str
    header: str
    body: str
    line: int


def strip_comments_and_strings(source: str) -> str:
    """Replace comments and string contents while preserving positions and lines."""
    chars = list(source)
    index = 0
    quote: str | None = None
    while index < len(chars):
        if quote:
            if chars[index] == "\\":
                chars[index] = " "
                if index + 1 < len(chars):
                    chars[index + 1] = " "
                index += 2
                continue
            if chars[index] == quote:
                quote = None
            if chars[index] != "\n":
                chars[index] = " "
            index += 1
            continue
        pair = "".join(chars[index : index + 2])
        if pair == "//":
            while index < len(chars) and chars[index] != "\n":
                chars[index] = " "
                index += 1
            continue
        if pair == "/*":
            chars[index] = chars[index + 1] = " "
            index += 2
            while index + 1 < len(chars) and "".join(chars[index : index + 2]) != "*/":
                if chars[index] != "\n":
                    chars[index] = " "
                index += 1
            if index + 1 < len(chars):
                chars[index] = chars[index + 1] = " "
                index += 2
            continue
        if chars[index] in {'"', "'"}:
            quote = chars[index]
            chars[index] = " "
        index += 1
    return "".join(chars)


def matching(source: str, start: int, opener: str, closer: str) -> int | None:
    depth = 0
    for index in range(start, len(source)):
        if source[index] == opener:
            depth += 1
        elif source[index] == closer:
            depth -= 1
            if depth == 0:
                return index
    return None


def contract_at(source: str, position: int) -> str:
    declarations = list(
        re.finditer(r"\b(?:contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)", source[:position])
    )
    return declarations[-1].group(1) if declarations else "<unknown>"


def functions(source: str) -> list[Function]:
    cleaned = strip_comments_and_strings(source)
    found: list[Function] = []
    pattern = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    for match in pattern.finditer(cleaned):
        params_end = matching(cleaned, match.end() - 1, "(", ")")
        if params_end is None:
            continue
        body_start = cleaned.find("{", params_end)
        semicolon = cleaned.find(";", params_end)
        if body_start < 0 or (semicolon >= 0 and semicolon < body_start):
            continue
        body_end = matching(cleaned, body_start, "{", "}")
        if body_end is None:
            continue
        found.append(
            Function(
                contract=contract_at(cleaned, match.start()),
                name=match.group(1),
                header=cleaned[match.start() : body_start],
                body=cleaned[body_start + 1 : body_end],
                line=cleaned.count("\n", 0, match.start()) + 1,
            )
        )
    return found


def identifiers(text: str) -> set[str]:
    return set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", text))


def source_variables(body: str) -> tuple[set[str], set[str]]:
    variables: set[str] = set()
    kinds: set[str] = set()
    for match in TUPLE_SOURCE_RE.finditer(body):
        kinds.add(match.group("kind"))
        for part in match.group("lhs").split(","):
            names = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", part)
            if names:
                variables.add(names[-1])
    for match in DIRECT_SOURCE_RE.finditer(body):
        kinds.add(match.group("kind"))
        variables.add(match.group("lhs"))
    return variables, kinds


def derived_variables(body: str, seeds: set[str]) -> set[str]:
    derived = set(seeds)
    changed = True
    while changed:
        changed = False
        for match in ASSIGN_RE.finditer(body):
            if match.group("lhs") in derived:
                continue
            if identifiers(match.group("rhs")) & derived:
                derived.add(match.group("lhs"))
                changed = True
    return derived


def value_sink(body: str, derived: set[str]) -> str | None:
    if not VALUE_CALL_RE.search(body):
        return None
    for match in re.finditer(r"\b(?:require|assert)\s*\((?P<condition>[^;]+)\)\s*;", body, re.DOTALL):
        if identifiers(match.group("condition")) & derived:
            return "spot-derived value gates value movement"
    for match in VALUE_CALL_RE.finditer(body):
        end = matching(body, body.find("(", match.start()), "(", ")")
        if end is not None and identifiers(body[match.start() : end + 1]) & derived:
            return "spot-derived value reaches a value-moving call"
    return None


def analyze_file(path: Path) -> tuple[list[dict[str, Any]], int, int, int]:
    source = path.read_text(encoding="utf-8", errors="replace")
    parsed = functions(source)
    findings: list[dict[str, Any]] = []
    prefiltered = int(not any(token in source for token in SOURCE_CALLS))
    if prefiltered:
        return findings, 0, prefiltered, 0
    router_contracts = {
        function.contract
        for function in parsed
        if function.name in ROUTER_FUNCTIONS
    }
    for function in parsed:
        if function.name in ROUTER_FUNCTIONS:
            continue
        seeds, kinds = source_variables(function.body)
        if not seeds or not kinds:
            continue
        derived = derived_variables(function.body, seeds)
        sink = value_sink(function.body, derived)
        if sink is None or GUARD_RE.search(function.body):
            continue
        if sink == "spot-derived value gates value movement":
            outcome = "uses that spot-derived value in a condition that gates value movement"
        else:
            outcome = "passes that spot-derived value to a value-moving call"
        findings.append(
            {
                "file": str(path),
                "line": function.line,
                "contract": function.contract,
                "function": function.name,
                "severity": "HIGH",
                "read_kind": sorted(kinds)[0],
                "sink_evidence": sink,
                "guard_absent": True,
                "why": (
                    f"Function `{function.name}` reads `{sorted(kinds)[0]}` and {outcome} without a "
                    "time-weighted, external-feed, staleness, or deviation guard, so a manipulable "
                    "spot observation can set a value-moving outcome."
                ),
            }
        )
    return findings, len(parsed), prefiltered, len(router_contracts)


def solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    if not target.is_dir():
        return []
    return sorted(path for path in target.rglob("*.sol") if path.is_file())


def analyze(target: Path) -> dict[str, Any]:
    files = solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    functions_scanned = 0
    files_prefiltered_out = 0
    router_contracts_suppressed = 0
    for path in files:
        try:
            file_findings, function_count, prefiltered, router_count = analyze_file(path)
        except OSError as exc:
            errors.append({"target": str(path), "message": str(exc)})
            continue
        findings.extend(file_findings)
        functions_scanned += function_count
        files_prefiltered_out += prefiltered
        router_contracts_suppressed += router_count
    if not files:
        errors.append({"target": str(target), "message": "no Solidity files found"})
    status = "error" if errors else ("review-needed" if findings else "pass")
    return {
        "schema": SCHEMA,
        "detector": {"id": DETECTOR_ID, "substrate": "source-structure"},
        "status": status,
        "findings": findings,
        "summary": {
            "files_scanned": len(files),
            "files_prefiltered_out": files_prefiltered_out,
            "functions_scanned": functions_scanned,
            "router_contracts_suppressed": router_contracts_suppressed,
            "findings_emitted": len(findings),
        },
        "errors": errors,
    }


def render_human(result: dict[str, Any]) -> str:
    lines = [
        f"{DETECTOR_ID}: {result['status']}",
        f"findings: {len(result['findings'])}",
        f"files_scanned: {result['summary']['files_scanned']}",
    ]
    for finding in result["findings"]:
        lines.append(
            f"- {finding['severity']} {finding['contract']}.{finding['function']} "
            f"({finding['file']}): {finding['read_kind']} reaches {finding['sink_evidence']}"
        )
    for error in result["errors"]:
        lines.append(f"error: {error['target']}: {error['message']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument("--solc-version", default="0.8.24", help="accepted for command compatibility")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", dest="format", action="store_const", const="json", default="json")
    output.add_argument("--human", dest="format", action="store_const", const="human")
    args = parser.parse_args(argv)

    target = Path(args.target).expanduser().resolve(strict=False)
    result = display_paths(analyze(target), target, args.target)
    print(render_human(result) if args.format == "human" else json.dumps(result, indent=2, sort_keys=True))
    return 2 if result["status"] == "error" else 0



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
