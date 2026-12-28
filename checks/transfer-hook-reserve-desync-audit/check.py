#!/usr/bin/env python3
"""Read-only Solidity prefilter for transfer-hook reserve desync risk."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any


HOOK_NAMES = {"_update", "_transfer", "_beforeTokenTransfer", "_afterTokenTransfer"}
SUPPLY_RE = re.compile(r"\b(_mint|mintReward|mint|_burn|burn)\s*\(")
PAIR_RE = re.compile(r"\b(pair|pancakePair|uniswapV2Pair|lpToken|ammPair|liquidityPair)\b", re.I)
DEAD_RE = re.compile(r"\b(DEAD|deadAddress|deadWallet)\b|0x0{0,35}dead|dEaD", re.I)
SYNC_RE = re.compile(r"\.sync\s*\(")
ZERO_GUARD_RE = re.compile(r"require\s*\(\s*amount\s*(?:!=\s*0|>\s*0)\s*[,)]")
MULT_RE = re.compile(r"\b(decimalsValue|decimals|multiplier|mult|scale|rate)\b")
BALANCE_DEBIT_RE = re.compile(r"\b(?:_balances|balances|balanceOf)\s*\[\s*(?P<target>[^\]]+?)\s*\]\s*-=", re.S)
BURN_CALL_RE = re.compile(r"\b(?P<name>_?burn)\s*\(\s*(?P<target>[^,\)]+)", re.S)
TRANSFER_CALL_RE = re.compile(r"\b(?P<name>_transfer|transferFrom|safeTransfer|transfer)\s*\((?P<args>[^;{}]*)\)", re.S)
LP_REMOVAL_NAME_RE = re.compile(r"(?:remove|burn|redeem|withdraw).*liquidity|liquidity.*(?:remove|burn|redeem|withdraw)|lp", re.I)
PAIR_SELF_GUARD_RE = re.compile(
    r"\bmsg\.sender\s*==\s*[^;\n)]*\b(?:pair|pancakePair|uniswapV2Pair|lpToken|ammPair|liquidityPair)\b|"
    r"\b(?:pair|pancakePair|uniswapV2Pair|lpToken|ammPair|liquidityPair)\b[^;\n)]*==\s*msg\.sender\b",
    re.I,
)
SETTER_RE = re.compile(
    r"function\s+\w*(?:Decimals|Multiplier|Mult|Scale|Rate)\w*\s*\([^)]*\)\s*(?:external|public)[^{;]*\{(?P<body>.*?)\n\s*\}",
    re.S,
)
FUNC_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def strip_comments(text: str) -> str:
    def blank(match: re.Match[str]) -> str:
        return "".join("\n" if char == "\n" else " " for char in match.group(0))

    token = re.compile(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*.*?\*/|//[^\n]*',
        re.S,
    )
    return token.sub(blank, text)


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def find_matching_brace(text: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    return len(text) - 1


def contract_scopes(text: str) -> list[tuple[str, int, int]]:
    scopes: list[tuple[str, int, int]] = []
    pattern = re.compile(
        r"\b(?:(?:abstract)\s+)?(?:contract|library|interface)\s+"
        r"(?P<name>[A-Za-z_]\w*)[^;{]*\{"
    )
    for match in pattern.finditer(text):
        opening = text.find("{", match.start(), match.end())
        closing = find_matching_brace(text, opening)
        scopes.append((f"{match.group('name')}@{match.start()}", opening, closing))
    return scopes


def scope_for_offset(scopes: list[tuple[str, int, int]], offset: int) -> str:
    containing = [scope for scope in scopes if scope[1] < offset < scope[2]]
    if not containing:
        return "<file>"
    return min(containing, key=lambda scope: scope[2] - scope[1])[0]


def find_matching_paren(text: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
    return len(text) - 1


def extract_param_names(params_source: str) -> set[str]:
    names: set[str] = set()
    for raw_part in params_source.split(","):
        part = re.sub(r"\b(memory|calldata|storage|payable|indexed)\b", " ", raw_part).strip()
        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", part)
        if len(tokens) < 2:
            continue
        candidate = tokens[-1]
        if candidate in {"address", "bool", "string"} or re.match(r"^(?:u?int|bytes)\d*$", candidate):
            continue
        names.add(candidate)
    return names


def extract_functions(text: str) -> dict[str, dict[str, Any]]:
    functions: dict[str, dict[str, Any]] = {}
    name_counts: dict[str, int] = {}
    scopes = contract_scopes(text)
    for match in FUNC_RE.finditer(text):
        name = match.group(1)
        brace = text.find("{", match.end())
        semicolon = text.find(";", match.end())
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue
        end = find_matching_brace(text, brace)
        param_end = find_matching_paren(text, match.end() - 1)
        header = text[match.start() : brace]
        count = name_counts.get(name, 0)
        name_counts[name] = count + 1
        key = name if count == 0 else f"{name}@{match.start()}"
        visibility_match = re.search(r"\b(external|public|internal|private)\b", header)
        functions[key] = {
            "key": key,
            "name": name,
            "scope": scope_for_offset(scopes, match.start()),
            "start": match.start(),
            "line": line_for(text, match.start()),
            "body": text[brace + 1 : end],
            "source": text[match.start() : end + 1],
            "params": extract_param_names(text[match.end() : param_end]),
            "visibility": visibility_match.group(1) if visibility_match else "",
        }
    return functions


def called_helpers(body: str, functions: dict[str, dict[str, Any]], scope: str) -> list[str]:
    helpers: list[str] = []
    for key, func in functions.items():
        if func["scope"] != scope:
            continue
        name = func["name"]
        if re.search(r"\b" + re.escape(name) + r"\s*\(", body):
            helpers.append(key)
    return helpers


def functions_named(functions: dict[str, dict[str, Any]], name: str) -> list[dict[str, Any]]:
    return [func for func in functions.values() if func["name"] == name]


def split_args(args_source: str) -> list[str]:
    args: list[str] = []
    start = 0
    depth = 0
    for index, char in enumerate(args_source):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(depth - 1, 0)
        elif char == "," and depth == 0:
            args.append(args_source[start:index].strip())
            start = index + 1
    tail = args_source[start:].strip()
    if tail:
        args.append(tail)
    return args


def is_pair_or_caller_influenced(target: str, params: set[str]) -> bool:
    normalized = target.strip()
    if PAIR_RE.search(normalized):
        return True
    for param in params:
        if re.search(r"\b" + re.escape(param) + r"\b", normalized):
            return True
    return bool(re.search(r"\b(?:msg\.sender|tx\.origin)\b", normalized))


def has_pair_balance_debit(
    func: dict[str, Any], functions: dict[str, dict[str, Any]]
) -> bool:
    body = func["body"]
    params = func.get("params", set())
    for match in BURN_CALL_RE.finditer(body):
        if any(
            candidate["scope"] == func["scope"] and candidate["name"] == match.group("name")
            for candidate in functions.values()
        ):
            continue
        if is_pair_or_caller_influenced(match.group("target"), params):
            return True
    for match in BALANCE_DEBIT_RE.finditer(body):
        if is_pair_or_caller_influenced(match.group("target"), params):
            return True
    for match in TRANSFER_CALL_RE.finditer(body):
        args = split_args(match.group("args"))
        name = match.group("name")
        if any(
            candidate["scope"] == func["scope"] and candidate["name"] == name
            for candidate in functions.values()
        ):
            continue
        target_index = 1 if name in {"_transfer", "transferFrom"} else 0
        if len(args) > target_index and PAIR_RE.search(args[target_index]):
            return True
    return False


def scan_scope(func: dict[str, Any], functions: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    scoped: list[dict[str, Any]] = []
    pending = [func]
    seen: set[str] = set()
    while pending:
        current = pending.pop(0)
        if current["key"] in seen:
            continue
        seen.add(current["key"])
        scoped.append(current)
        for helper in called_helpers(current["body"], functions, current["scope"]):
            if helper not in seen:
                pending.append(functions[helper])
    return scoped


def is_pair_owned_liquidity_removal(func: dict[str, Any], scoped: list[dict[str, Any]]) -> bool:
    # Access control is not a mitigation for invariant 5. Suppress only the narrow
    # clean-negative shape: an obvious LP-removal function that is callable solely
    # by the pair itself.
    if not LP_REMOVAL_NAME_RE.search(func["name"]):
        return False
    source = "\n".join(item["source"] for item in scoped)
    return bool(PAIR_SELF_GUARD_RE.search(source))


def add_pair_burn_sync_finding(findings: list[dict[str, Any]], path: Path, func: dict[str, Any], evidence: str) -> None:
    add_finding(
        findings,
        path,
        func["line"],
        "high",
        f"Function {func['name']} can debit an AMM pair balance and sync reserves",
        evidence,
        5,
    )


def has_transferfrom_zero_guard(functions: dict[str, dict[str, Any]], scope: str) -> bool:
    for func in functions.values():
        if func["scope"] != scope or func["name"] not in {"transferFrom", "_spendAllowance"}:
            continue
        if ZERO_GUARD_RE.search(func["body"][:300]):
            return True
    return False


def add_finding(findings: list[dict[str, Any]], path: Path, line: int, severity: str, title: str, evidence: str, invariant: int) -> None:
    findings.append(
        {
            "id": f"TRANSFER-HOOK-RESERVE-DESYNC-{len(findings) + 1:03d}",
            "class": "transfer-hook-reserve-desync",
            "kind": "desync-review-needed",
            "source": "transfer-hook-reserve-desync-audit",
            "severity": severity,
            "title": title,
            "file": str(path),
            "line": line,
            "invariant": invariant,
            "evidence": evidence.strip()[:500],
        }
    )


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    text = strip_comments(raw)
    functions = extract_functions(text)
    scopes = contract_scopes(text)
    owner_settable_scopes = {
        scope_for_offset(scopes, match.start())
        for match in SETTER_RE.finditer(text)
        if ("onlyOwner" in match.group(0) or "owner" in match.group(0))
        and MULT_RE.search(match.group("body"))
        and re.search(r"\b=", match.group("body"))
    }
    findings: list[dict[str, Any]] = []

    if owner_settable_scopes:
        for match in SETTER_RE.finditer(text):
            if scope_for_offset(scopes, match.start()) in owner_settable_scopes:
                add_finding(
                    findings,
                    path,
                    line_for(text, match.start()),
                    "medium",
                    "Owner-settable runtime multiplier can affect transfer math",
                    match.group(0),
                    3,
                )

    for hook_name in sorted(HOOK_NAMES):
        for hook in functions_named(functions, hook_name):
            owner_settable = hook["scope"] in owner_settable_scopes
            zero_guard = has_transferfrom_zero_guard(functions, hook["scope"])
            bodies = [
                (item["name"], item["body"], item["line"])
                for item in scan_scope(hook, functions)
            ]

            combined = "\n".join(body for _, body, _ in bodies)
            supply = bool(SUPPLY_RE.search(combined))
            pair = bool(PAIR_RE.search(combined))
            dead = bool(DEAD_RE.search(combined))
            sync = bool(SYNC_RE.search(combined))
            multiplier = bool(MULT_RE.search(combined))
            missing_zero_guard = not zero_guard

            if supply:
                add_finding(
                    findings,
                    path,
                    hook["line"],
                    "medium",
                    f"Transfer hook {hook_name} reaches supply mutation",
                    combined,
                    1,
                )
            if multiplier and owner_settable:
                add_finding(
                    findings,
                    path,
                    hook["line"],
                    "medium",
                    f"Transfer hook {hook_name} uses owner-settable multiplier state",
                    combined,
                    3,
                )
            if missing_zero_guard and supply:
                add_finding(
                    findings,
                    path,
                    hook["line"],
                    "medium",
                    f"Transfer hook {hook_name} has supply effects without explicit zero-amount transferFrom guard",
                    combined,
                    2,
                )
            if supply and (pair or dead) and not sync:
                add_finding(
                    findings,
                    path,
                    hook["line"],
                    "high",
                    f"Transfer hook {hook_name} can mutate supply touching pair/dead address without sync",
                    combined,
                    4,
                )
            elif supply and pair and sync:
                add_finding(
                    findings,
                    path,
                    hook["line"],
                    "low",
                    f"Transfer hook {hook_name} mutates supply near pair but calls sync",
                    combined,
                    4,
                )

    for func in functions.values():
        if func["visibility"] not in {"external", "public"}:
            continue
        scoped = scan_scope(func, functions)
        if is_pair_owned_liquidity_removal(func, scoped):
            continue
        sync = any(SYNC_RE.search(item["body"]) for item in scoped)
        pair_debit = any(has_pair_balance_debit(item, functions) for item in scoped)
        if pair_debit and sync:
            evidence = "\n".join(item["source"] for item in scoped)
            add_pair_burn_sync_finding(findings, path, func, evidence)
    return findings


def iter_solidity(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    files: list[Path] = []
    for root, _, names in os.walk(target):
        for name in names:
            if name.endswith(".sol"):
                files.append(Path(root) / name)
    return sorted(files)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity file or directory to scan")
    args = parser.parse_args()

    target = Path(args.target)
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    paths: list[Path] = []
    if not target.exists():
        errors.append(f"{target}: path does not exist")
    else:
        paths = iter_solidity(target)
        if not paths:
            errors.append(f"{target}: no Solidity files found")
    for path in paths:
        try:
            findings.extend(scan_file(path))
        except OSError as exc:
            errors.append(f"{path}: {exc}")

    summary = {key: 0 for key in ("critical", "high", "medium", "low", "unknown")}
    for finding in findings:
        summary[finding.get("severity", "unknown")] = summary.get(finding.get("severity", "unknown"), 0) + 1
    summary["total"] = len(findings)
    status = "error" if errors else ("review-needed" if findings else "pass")
    print(
        json.dumps(
            {
                "schema": "openwatch.findings.v1",
                "gate": "transfer-hook-reserve-desync-audit",
                "status": status,
                "target": str(target),
                "files_scanned": len(paths),
                "summary": summary,
                "findings": findings,
                "errors": errors,
            },
            indent=2,
            sort_keys=True,
        )
    )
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
    sys.exit(main())
