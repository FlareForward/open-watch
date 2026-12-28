#!/usr/bin/env python3
"""split-invariant-redemption-pricing-audit -- read-only heuristic detector.

Flags a state-mutating public/external redemption function
(redeem/defund/withdraw/swap/sell/burn-for-assets, name-independent) that
prices the operation as the AVERAGE of two reserve/supply-derived price reads
which STRADDLE the state mutation the same function performs:

    p0 = f(V)                 // pre-mutation read
    p1 = f(V - amount)        // post-mutation read
    payout = amount * (p0 + p1) / 2     // or (p0 + p1) >> 1, or a midpoint helper

The payout is then NOT invariant under call-splitting -- sum_i f(x_i) != f(x)
over a partition of the amount -- and the sign of the gap is attacker-controllable
by fragmenting (or batching) calls.

Source incident: USM stablecoin, Ethereum, 2026-08-10, ~$136K, defund() /
ethFromDefund() root cause.
  - https://hacked.slowmist.io/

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

CITATION = (
    "USM stablecoin split-invariant defund() incident, Ethereum 2026-08-10 (~$136K); "
    "https://hacked.slowmist.io/"
)

RULE_ID = "SPLIT-INVARIANT-PRICING"
SEVERITY = "high"

# Redemption verbs -- recorded for context; detection does NOT require the name.
REDEEM_VERB_RE = re.compile(
    r"(?i)redeem|defund|withdraw|\bswap\b|\bsell\b|burn|cashout|cash_out|unstake|exit"
)

# Reserve/supply-like state vocabulary (a token is "V-like" if it matches).
V_KEYWORDS_RE = re.compile(
    r"(?i)reserve|supply|pool|liquidity|balance|assets|shares|collateral|backing|deposits"
)

# Endpoint-average patterns. Operands captured as groups 1 and 2.
#   (a + b) / 2      (a + b) >> 1
# A trailing `)*` tolerates wrapper parens between the average group and `/ 2`
# (e.g. `amount * (p0 + p1) / 2` vs `(amount * (p0 + p1)) / 2`).
AVG_DIV2_RE = re.compile(r"\(\s*([^()+]+?)\s*\+\s*([^()+]+?)\s*\)[\s)]*/\s*2\b")
AVG_SHR1_RE = re.compile(r"\(\s*([^()+]+?)\s*\+\s*([^()+]+?)\s*\)[\s)]*>>\s*1\b")
# Named midpoint / mean helper: midpoint(a, b), average(a,b), avg(a,b), ...
# The leading `_` is optional on the averaging names so underscore-prefixed
# helpers (`_avg`, `_average`, `_mean`, `_midpoint`, alongside the existing
# `_mid`) are covered too -- `\b` alone left them uncovered because there is no
# word boundary between `_` and a letter. Kept anchored to a call form
# (name immediately followed by `(`) so ordinary identifiers that merely contain
# these substrings (e.g. `averageBlockTime`, a var named `average`) do NOT match.
AVG_HELPER_RE = re.compile(
    r"(?i)\b(?:_?midpoint|_?average|_?avg|_?mean|trapezoid|_mid|meanOf)\s*\(\s*"
    r"([^(),]+?)\s*,\s*([^(),]+?)\s*\)"
)

# A subtraction whose left operand is a V-like identifier: the "post" derivation.
SUB_RE = re.compile(r"\b([A-Za-z_]\w*)\s*-\s*([A-Za-z_]\w*)")

# Partition-invariance guards that SUPPRESS a finding (safe direction: under-flag).
SUPPRESS_RE = re.compile(
    r"(?i)snapshot|checkpoint|cumulative|integral|antideriv|\btwap\b|"
    r"timeweighted|time_weighted|time-weighted"
)

FUNC_RE = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(")
IDENT_RE = re.compile(r"[A-Za-z_]\w*")
# plain assignment `name = ` (not ==, !=, >=, <=)
ASSIGN_RE = re.compile(r"(?<![=!<>])\b([A-Za-z_]\w*)\s*=(?![=])")
# local var assignment with RHS: `[type] name = <rhs>;`. Captures offset via finditer.
LOCAL_ASSIGN_RE = re.compile(r"\b([A-Za-z_]\w*)\s*=(?![=])\s*([^;]+);")


def strip_comments(text: str) -> str:
    """Blank out comments and string literals, preserving offsets and line numbers."""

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


def extract_functions(text: str) -> list[dict[str, Any]]:
    functions: list[dict[str, Any]] = []
    for match in FUNC_RE.finditer(text):
        name = match.group(1)
        brace = text.find("{", match.end())
        semicolon = text.find(";", match.end())
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue  # interface / abstract declaration, no body
        end = find_matching_brace(text, brace)
        functions.append(
            {
                "name": name,
                "line": line_for(text, match.start()),
                "header": text[match.start():brace],
                "body": text[brace + 1 : end],
                "body_offset": brace + 1,
            }
        )
    return functions


def is_vlike(token: str) -> bool:
    return bool(V_KEYWORDS_RE.search(token))


def ordered_assignments(body: str) -> list[tuple[int, str, str]]:
    """(offset, name, rhs) for every local assignment, in source order."""
    return [(m.start(), m.group(1), m.group(2)) for m in LOCAL_ASSIGN_RE.finditer(body)]


def last_assignment(
    name: str, before: int, assigns: list[tuple[int, str, str]]
) -> tuple[int, str] | None:
    """Most-recent assignment of `name` strictly before offset `before` -> (offset, rhs).

    Ordering matters: a value read here is derived from the assignment that ran
    *before* this point, never from a later state-mutation reassignment of the
    same variable (that is the classic reserve/supply write this bug straddles).
    """
    best: tuple[int, str] | None = None
    for off, nm, rhs in assigns:
        if nm == name and off < before and (best is None or off > best[0]):
            best = (off, rhs)
    return best


def trace_kinds(
    expr: str,
    before: int,
    assigns: list[tuple[int, str, str]],
    depth: int = 0,
) -> set[str]:
    """Kinds carried by an expression's derivation chain.

    'post' -> the chain contains a `Vlike - x` subtraction (a reduced reserve/supply
              read taken AFTER, or as if after, the mutation).
    'pre'  -> the chain reads a reserve/supply-like symbol directly (a base value).
    Resolution is ordering-aware and recursive through local assignments.
    """
    kinds: set[str] = set()
    if depth > 8:
        return kinds
    # Inline `Vlike - x` subtraction anywhere in this expression -> a post read.
    for sm in SUB_RE.finditer(expr):
        if is_vlike(sm.group(1)):
            kinds.add("post")
    for ident in IDENT_RE.findall(expr):
        asg = last_assignment(ident, before, assigns)
        if asg is not None:
            off, rhs = asg
            kinds |= trace_kinds(rhs, off, assigns, depth + 1)
        elif is_vlike(ident):
            kinds.add("pre")  # unresolved Vlike symbol = base state/param read
    return kinds


def straddles(a: str, b: str, avg_offset: int, assigns: list[tuple[int, str, str]]) -> bool:
    """True when the two average operands are pre/post reads that straddle the mutation.

    Fires only when BOTH operands are reserve/supply-derived prices (each carries a
    'pre' read) AND exactly ONE of them additionally carries a 'post' (reduced-supply)
    read -- i.e. p0 = f(V) and p1 = f(V - amount) averaged together.
    """
    ka = trace_kinds(a, avg_offset, assigns)
    kb = trace_kinds(b, avg_offset, assigns)
    both_priced = "pre" in ka and "pre" in kb
    exactly_one_post = ("post" in ka) != ("post" in kb)
    return both_priced and exactly_one_post


def writes_vlike_state(body: str, state_vars: set[str]) -> str | None:
    """Return the name of a V-like state var this function assigns to, if any."""
    for m in ASSIGN_RE.finditer(body):
        name = m.group(1)
        if name in state_vars and is_vlike(name):
            return name
    # Fall back: any V-like plain assignment target (covers state vars the coarse
    # top-level extractor may have missed, e.g. inherited/packed decls).
    for m in ASSIGN_RE.finditer(body):
        if is_vlike(m.group(1)):
            return m.group(1)
    return None


STATE_DECL_RE = re.compile(
    r"^\s*(?:mapping\s*\([^;]+?\)|[A-Za-z_][\w\.]*(?:\[\])?)\s+"
    r"(?:(?:public|private|internal|immutable|constant|override|transient)\s+)*"
    r"([A-Za-z_]\w*)\s*(?:=[^;]*)?;",
    re.M,
)


def extract_state_vars(text: str, functions: list[dict[str, Any]]) -> set[str]:
    spans = [
        (f["body_offset"], f["body_offset"] + len(f["body"]))
        for f in functions
    ]
    names: set[str] = set()
    for m in STATE_DECL_RE.finditer(text):
        off = m.start()
        if any(a <= off <= b for a, b in spans):
            continue
        names.add(m.group(1))
    return names


def iter_average_matches(body: str):
    for rx in (AVG_DIV2_RE, AVG_SHR1_RE, AVG_HELPER_RE):
        for m in rx.finditer(body):
            yield m


def scan_file(text_raw: str, path: Path) -> list[dict[str, Any]]:
    text = strip_comments(text_raw)
    findings: list[dict[str, Any]] = []
    functions = extract_functions(text)
    state_vars = extract_state_vars(text, functions)

    for func in functions:
        body = func["body"]
        header = func["header"]
        if not re.search(r"\b(external|public)\b", header):
            continue
        if re.search(r"\bview\b|\bpure\b", header):
            continue  # not state-mutating
        mutated = writes_vlike_state(body, state_vars)
        if not mutated:
            continue
        if SUPPRESS_RE.search(body):
            continue  # single snapshot / checkpoint / cumulative / integral / TWAP guard

        assigns = ordered_assignments(body)

        for m in iter_average_matches(body):
            a, b = m.group(1), m.group(2)
            if straddles(a, b, m.start(), assigns):
                line = line_for(text, func["body_offset"] + m.start())
                verb = REDEEM_VERB_RE.search(func["name"])
                verb_note = f" ({verb.group(0)}-style)" if verb else ""
                findings.append(
                    {
                        "id": RULE_ID,
                        "rule": "split-invariant redemption pricing",
                        "severity": SEVERITY,
                        "file": str(path),
                        "line": line,
                        "function": func["name"],
                        "why": (
                            f"Function `{func['name']}` prices one state-changing redemption from "
                            "the average of values read before and after its own mutation, so one "
                            "large call can pay differently from the same amount split across calls."
                        ),
                        "evidence": (
                            f"function {func['name']}{verb_note} prices the operation as an "
                            f"endpoint average '{m.group(0).strip()}' of a pre-mutation read and a "
                            f"post-mutation read (V-like '{mutated}' mutated in the same function); "
                            "payout is not invariant under call-splitting -- no snapshot/checkpoint/"
                            "cumulative/integral/TWAP guard fixes the price once for the whole amount"
                        ),
                        "citation": CITATION,
                    }
                )
                break  # one finding per function is enough signal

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
        if not paths and target.is_file():
            errors.append(f"{target}: not a .sol file")
        elif not paths:
            errors.append(f"{target}: no Solidity files found")
        for path in paths:
            try:
                findings.extend(scan_file(path.read_text(encoding="utf-8", errors="replace"), path))
                scanned += 1
            except OSError as exc:
                errors.append(f"{path}: {exc}")

    summary = {key: 0 for key in ("critical", "high", "medium", "low", "unknown")}
    for finding in findings:
        sev = finding.get("severity", "unknown")
        summary[sev] = summary.get(sev, 0) + 1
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
                "detector": "split-invariant-redemption-pricing-audit",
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
