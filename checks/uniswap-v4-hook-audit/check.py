#!/usr/bin/env python3
"""Read-only heuristic check for Uniswap v4 hooks.

Scans Solidity sources that look like Uniswap v4 hook contracts (BaseHook /
IHooks / hook callback names) and emits structured findings for seven
heuristics distilled from Trail of Bits' 2026-07-30 post
"Building secure Uniswap v4 hooks":
https://blog.trailofbits.com/2026/07/30/building-secure-uniswap-v4-hooks/

Regex / light structural parsing only (no AST, no compilation, stdlib only).
Report-only: this tool NEVER modifies audited code.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

CITATION = "https://blog.trailofbits.com/2026/07/30/building-secure-uniswap-v4-hooks/"

CALLBACKS = [
    "beforeInitialize",
    "afterInitialize",
    "beforeAddLiquidity",
    "afterAddLiquidity",
    "beforeRemoveLiquidity",
    "afterRemoveLiquidity",
    "beforeSwap",
    "afterSwap",
    "beforeDonate",
    "afterDonate",
]

REMOVE_CALLBACKS = {"beforeRemoveLiquidity", "afterRemoveLiquidity"}

# rule number -> (rule id, rule name, severity)
RULES = {
    1: ("UV4H-001", "UNRESTRICTED-CALLBACK", "high"),
    2: ("UV4H-002", "UNTRUSTED-POOL", "medium"),
    3: ("UV4H-003", "DELTA-SETTLEMENT", "high"),
    4: ("UV4H-004", "CROSS-CALLBACK-STATE", "medium"),
    5: ("UV4H-005", "PERMISSION-BIT-MISMATCH", "medium"),
    6: ("UV4H-006", "EXIT-BLOCKING-DEPENDENCY", "high"),
    7: ("UV4H-007", "TIMING-MISMATCH", "medium"),
}

FUNC_RE = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(")

# Rule 1: guard tokens (structural: modifier list of the callback, or an
# explicit msg.sender-vs-manager comparison in the callback body).
GUARD_HEADER_RE = re.compile(r"\bonly\w*[Mm]anager\b|\b\w*[Mm]anagerOnly\b|\bselfOnly\b")
GUARD_BODY_RE = re.compile(
    r"msg\.sender\s*[!=]=\s*(?:address\s*\(\s*)?\w*[Mm]anager\w*"
)

# Rule 2: pool identity used for routing/accounting + no validation anywhere.
POOL_USE_RE = re.compile(r"\bkey\s*\.\s*toId\s*\(|\btoId\s*\(\s*key\s*\)|\bPoolId\s+\w+\s*=")
VALIDATE_RE = re.compile(
    r"(?i)allowlist|whitelist|allowedPool|isAllowed|validPool|validatePool|"
    r"approvedPool|onlyValidPool|permissionedPool|registeredPool"
)
STATE_WRITE_RE = re.compile(r"=(?!=)")

# Rule 3: BalanceDelta arithmetic without settlement reconciliation.
DELTA_RE = re.compile(r"\bBalanceDelta\b|\bBeforeSwapDelta\b|\.amount0\s*\(|\.amount1\s*\(")
ARITH_RE = re.compile(r"[+\-]\s*=|[\w\)\]]\s*[+\-]\s*[\w\(]")
SETTLE_RE = re.compile(
    r"\.settle\s*[\({]|\.take\s*[\({]|\bCurrencySettler\b|settleCurrency|"
    r"require\s*\([^;]*==\s*0"
)

# Rule 4: reentrancy/nesting guard tokens (contract-wide).
NESTING_GUARD_RE = re.compile(r"(?i)nonreentrant|reentrancyguard|_locked|_entered|nesting\b|reentran")

# Rule 6: external-call shapes and receivers.
EXT_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*(?:\{[^}]*\})?\s*\(")
CAST_CALL_RE = re.compile(r"\b(I[A-Z]\w*)\s*\(\s*[\w\.]+\s*\)\s*\.\s*([A-Za-z_]\w*)\s*(?:\{[^}]*\})?\s*\(")
LOWLEVEL_CALL_RE = re.compile(r"\.\s*(?:call|delegatecall|staticcall)\s*[\({]")
DEP_NAME_RE = re.compile(r"(?i)oracle|reward|registry|feed|distributor|router|staking|incentive|token")
SAFE_RECEIVERS = {
    "abi", "msg", "this", "super", "block", "tx", "type", "address",
    "key", "params", "delta", "hookData", "uint256", "int256",
}
SAFE_MEMBERS = {"amount0", "amount1", "toId", "toBalanceDelta", "wrap", "unwrap", "selector"}
VALUE_TYPE_HINTS = {
    "PoolKey", "PoolId", "BalanceDelta", "BeforeSwapDelta", "Currency", "Hooks",
}

# Rule 7: pre-swap price reads consumed as post-swap truth.
PRICE_RE = re.compile(
    r"(?i)slot0|sqrtPriceX96|getReserves|latestAnswer|latestRoundData|spotPrice|currentPrice"
)
POST_USE_RE = re.compile(r"(?i)\b(?:last|cached|post|final|settled|stored)\w*\s*(?:\[[^\]]*\]\s*)?=(?!=)")
AMOUNT_ARITH_RE = re.compile(r"amountSpecified\s*[*/+\-]|[*/+\-]\s*\w*amountSpecified")

PERM_PAIR_RE = re.compile(r"(\w+)\s*:\s*(true|false)")

STATE_DECL_RE = re.compile(
    r"^\s*(mapping\s*\([^;]+?\)|[A-Za-z_][\w\.]*(?:\[\])?)\s+"
    r"((?:(?:public|private|internal|immutable|constant|override|transient)\s+)*)"
    r"([A-Za-z_]\w*)\s*(=[^;]*)?;",
    re.M,
)

KEYWORD_NOT_TYPE = {
    "return", "returns", "emit", "revert", "require", "assert", "delete",
    "new", "if", "else", "for", "while", "do", "import", "pragma", "using",
    "function", "modifier", "event", "error", "enum", "struct",
}


def strip_comments(text: str) -> str:
    """Blank out comments while preserving byte offsets and line numbers."""

    def repl(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group(0))

    text = re.sub(r"/\*.*?\*/", repl, text, flags=re.S)
    text = re.sub(r'"(?:[^"\\\n]|\\.)*"', lambda m: '"' + " " * (len(m.group(0)) - 2) + '"', text)
    text = re.sub(r"//[^\n]*", repl, text)
    return text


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


def extract_functions(text: str) -> dict[str, dict[str, Any]]:
    functions: dict[str, dict[str, Any]] = {}
    for match in FUNC_RE.finditer(text):
        name = match.group(1)
        brace = text.find("{", match.end())
        semicolon = text.find(";", match.end())
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue  # interface / abstract declaration, no body
        end = find_matching_brace(text, brace)
        functions[name] = {
            "name": name,
            "line": line_for(text, match.start()),
            "header": text[match.start():brace],
            "body": text[brace + 1 : end],
            "start": match.start(),
            "end": end,
        }
    return functions


def extract_state_vars(text: str, functions: dict[str, dict[str, Any]]) -> dict[str, str]:
    spans = [(f["start"], f["end"]) for f in functions.values()]
    state_vars: dict[str, str] = {}
    for match in STATE_DECL_RE.finditer(text):
        offset = match.start()
        if any(start <= offset <= end for start, end in spans):
            continue  # local declaration inside a function body
        type_name = match.group(1).strip()
        var_name = match.group(3)
        if type_name in KEYWORD_NOT_TYPE or var_name in KEYWORD_NOT_TYPE:
            continue
        state_vars[var_name] = type_name
    return state_vars


def hook_functions(functions: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Map canonical callback name -> the implementing function (external or _internal)."""
    hooks: dict[str, dict[str, Any]] = {}
    for cb in CALLBACKS:
        if cb in functions:
            hooks[cb] = functions[cb]
        elif "_" + cb in functions:
            hooks[cb] = functions["_" + cb]
    return hooks


def is_relevant(text: str) -> bool:
    if re.search(r"\bBaseHook\b|\bIHooks\b", text):
        return True
    return any(re.search(r"\bfunction\s+_?" + cb + r"\b", text) for cb in CALLBACKS)


def snippet(source: str, limit: int = 300) -> str:
    return " ".join(source.split())[:limit]


def add_finding(
    findings: list[dict[str, Any]],
    rule_no: int,
    path: Path,
    line: int,
    title: str,
    evidence: str,
) -> None:
    rule_id, rule_name, severity = RULES[rule_no]
    findings.append(
        {
            "id": rule_id,
            "rule": rule_name,
            "class": "uniswap-v4-hook",
            "source": "uniswap-v4-hook-audit",
            "severity": severity,
            "title": title,
            "file": str(path),
            "line": line,
            "evidence": snippet(evidence),
            "citation": CITATION,
        }
    )


# ---------------------------------------------------------------- rule checks


def check_rule1_unrestricted_callback(
    text: str, functions: dict[str, dict[str, Any]], path: Path, findings: list[dict[str, Any]]
) -> None:
    inherits_basehook = bool(re.search(r"\bis\b[^{]*\bBaseHook\b", text))
    for cb in CALLBACKS:
        for variant in (cb, "_" + cb):
            func = functions.get(variant)
            if not func:
                continue
            if variant.startswith("_"):
                if inherits_basehook:
                    # BaseHook's external wrapper enforces onlyPoolManager
                    # before dispatching to the internal _callback override.
                    continue
                if not re.search(r"\b(external|public)\b", func["header"]):
                    continue  # internal helper with no external surface known
            if GUARD_HEADER_RE.search(func["header"]):
                continue
            if GUARD_BODY_RE.search(func["body"]):
                continue
            add_finding(
                findings,
                1,
                path,
                func["line"],
                f"Hook callback {variant} has no poolManager caller guard "
                "(no onlyPoolManager-style modifier, no msg.sender check)",
                func["header"],
            )


def check_rule2_untrusted_pool(
    text: str, hooks: dict[str, dict[str, Any]], path: Path, findings: list[dict[str, Any]]
) -> None:
    if VALIDATE_RE.search(text):
        return  # some pool allowlist/validation vocabulary exists contract-wide
    for cb, func in hooks.items():
        body = func["body"]
        if POOL_USE_RE.search(body) and STATE_WRITE_RE.search(body):
            add_finding(
                findings,
                2,
                path,
                func["line"],
                f"Callback {func['name']} routes/accounts on PoolKey/PoolId with no "
                "pool allowlist or validation anywhere in the contract "
                "(any permissionless pool can drive this hook)",
                body,
            )


def check_rule3_delta_settlement(
    hooks: dict[str, dict[str, Any]], path: Path, findings: list[dict[str, Any]]
) -> None:
    for cb, func in hooks.items():
        body = func["body"]
        if not DELTA_RE.search(body):
            continue
        if not ARITH_RE.search(body):
            continue
        if SETTLE_RE.search(body):
            continue
        add_finding(
            findings,
            3,
            path,
            func["line"],
            f"Callback {func['name']} performs BalanceDelta arithmetic with no "
            "settle/take reconciliation or ==0 settlement assertion in the same body",
            body,
        )


def check_rule4_cross_callback_state(
    text: str,
    hooks: dict[str, dict[str, Any]],
    state_vars: dict[str, str],
    path: Path,
    findings: list[dict[str, Any]],
) -> None:
    if NESTING_GUARD_RE.search(text):
        return  # a reentrancy/nesting guard vocabulary exists contract-wide
    before = hooks.get("beforeSwap")
    after = hooks.get("afterSwap")
    if not before or not after:
        return
    for direction, writer, reader in (
        ("beforeSwap->afterSwap", before, after),
        ("afterSwap->beforeSwap", after, before),
    ):
        shared: list[str] = []
        for name in state_vars:
            write_re = re.compile(
                r"\b" + re.escape(name) + r"\s*(?:\[[^\]]*\]\s*)?(?:[+\-|&^*/])?=(?!=)"
            )
            read_re = re.compile(r"\b" + re.escape(name) + r"\b")
            if write_re.search(writer["body"]) and read_re.search(reader["body"]):
                shared.append(name)
        if shared:
            add_finding(
                findings,
                4,
                path,
                writer["line"],
                f"State {sorted(shared)} written in {writer['name']} and read in "
                f"{reader['name']} ({direction}) with no reentrancy/nesting guard -- "
                "nested or interleaved pool actions can corrupt this state",
                writer["body"],
            )


def check_rule5_permission_bits(
    functions: dict[str, dict[str, Any]], path: Path, findings: list[dict[str, Any]]
) -> None:
    perm_func = functions.get("getHookPermissions") or functions.get("hookPermissions")
    if not perm_func:
        return  # nothing declared to cross-reference
    declared = {
        name: value == "true"
        for name, value in PERM_PAIR_RE.findall(perm_func["body"])
        if name in CALLBACKS
    }
    implemented = {cb for cb in CALLBACKS if cb in functions or "_" + cb in functions}
    for cb in CALLBACKS:
        if cb not in declared:
            continue
        if declared[cb] and cb not in implemented:
            add_finding(
                findings,
                5,
                path,
                perm_func["line"],
                f"getHookPermissions declares {cb}: true but no {cb}/_{cb} "
                "implementation body exists",
                perm_func["body"],
            )
        elif not declared[cb] and cb in implemented:
            add_finding(
                findings,
                5,
                path,
                perm_func["line"],
                f"Callback {cb} is implemented but getHookPermissions declares "
                f"{cb}: false (bit will never route to the code)",
                perm_func["body"],
            )


def _try_prefixed(body: str, offset: int) -> bool:
    prefix = body[max(0, offset - 12) : offset]
    return bool(re.search(r"\btry\s*$", prefix))


def check_rule6_exit_blocking(
    hooks: dict[str, dict[str, Any]],
    state_vars: dict[str, str],
    path: Path,
    findings: list[dict[str, Any]],
) -> None:
    for cb in REMOVE_CALLBACKS:
        func = hooks.get(cb)
        if not func:
            continue
        body = func["body"]
        flagged: list[str] = []
        for match in EXT_CALL_RE.finditer(body):
            receiver, member = match.group(1), match.group(2)
            if receiver in SAFE_RECEIVERS or member in SAFE_MEMBERS:
                continue
            if re.search(r"(?i)manager", receiver):
                continue  # calls into the PoolManager are the essential rail
            if _try_prefixed(body, match.start()):
                continue
            receiver_type = state_vars.get(receiver, "")
            contract_typed = (
                receiver_type[:1].isupper()
                and receiver_type not in VALUE_TYPE_HINTS
                and not receiver_type.startswith("mapping")
            )
            if contract_typed or DEP_NAME_RE.search(receiver):
                flagged.append(f"{receiver}.{member}(...)")
        for match in CAST_CALL_RE.finditer(body):
            cast_type, member = match.group(1), match.group(2)
            if re.search(r"(?i)manager", cast_type) or member in SAFE_MEMBERS:
                continue
            if _try_prefixed(body, match.start()):
                continue
            flagged.append(f"{cast_type}(...).{member}(...)")
        for match in LOWLEVEL_CALL_RE.finditer(body):
            if not _try_prefixed(body, match.start()):
                flagged.append(match.group(0).strip())
        if flagged:
            add_finding(
                findings,
                6,
                path,
                func["line"],
                f"Callback {func['name']} makes external dependency call(s) "
                f"{sorted(set(flagged))} without try/catch -- a dependency revert "
                "blocks liquidity exit (DoS on withdrawal)",
                body,
            )


def check_rule7_timing_mismatch(
    hooks: dict[str, dict[str, Any]], path: Path, findings: list[dict[str, Any]]
) -> None:
    func = hooks.get("beforeSwap")
    if not func:
        return
    body = func["body"]
    if not PRICE_RE.search(body):
        return
    if POST_USE_RE.search(body) or AMOUNT_ARITH_RE.search(body):
        add_finding(
            findings,
            7,
            path,
            func["line"],
            f"Callback {func['name']} reads price/slot0/reserve state pre-swap and "
            "stores or consumes it as if it reflected settled post-swap state "
            "(the swap has not executed yet in beforeSwap)",
            body,
        )


# ------------------------------------------------------------------- scanning


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    text = strip_comments(raw)
    if not is_relevant(text):
        return []
    functions = extract_functions(text)
    hooks = hook_functions(functions)
    state_vars = extract_state_vars(text, functions)
    findings: list[dict[str, Any]] = []
    check_rule1_unrestricted_callback(text, functions, path, findings)
    check_rule2_untrusted_pool(text, hooks, path, findings)
    check_rule3_delta_settlement(hooks, path, findings)
    check_rule4_cross_callback_state(text, hooks, state_vars, path, findings)
    check_rule5_permission_bits(functions, path, findings)
    check_rule6_exit_blocking(hooks, state_vars, path, findings)
    check_rule7_timing_mismatch(hooks, path, findings)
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
    parser.add_argument("target", help="Solidity file or directory to scan (read-only)")
    args = parser.parse_args()

    target = Path(args.target)
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    scanned = 0

    if not target.exists():
        errors.append(f"{target}: path does not exist")
    else:
        paths = iter_solidity(target)
        if not paths:
            if target.is_file():
                errors.append(f"{target}: not a .sol file")
            else:
                errors.append("no Solidity files found")
        for path in paths:
            try:
                findings.extend(scan_file(path))
                scanned += 1
            except OSError as exc:
                errors.append(f"{path}: {exc}")

    summary = {key: 0 for key in ("critical", "high", "medium", "low", "unknown")}
    for finding in findings:
        severity = finding.get("severity", "unknown")
        summary[severity] = summary.get(severity, 0) + 1
    summary["total"] = len(findings)

    if errors:
        status = "error"
    elif findings:
        status = "review-needed"
    else:
        status = "pass"

    print(
        json.dumps(
            {
                "schema": "openwatch.findings.v1",
                "detector": "uniswap-v4-hook-audit",
                "status": status,
                "target": str(target),
                "files_scanned": scanned,
                "citation": CITATION,
                "summary": summary,
                "findings": findings,
                "errors": errors,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if errors else 0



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
