#!/usr/bin/env python3
"""OWASP Smart Contract Top 10: 2026 coverage gate.

The scanner is intentionally heuristic. It emits one category row per
OWASP category and exits non-zero only for SC02 or SC10 FAIL rows.
"""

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
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


TOOL = "owasp-sc-top10-2026-coverage-gate"
VERSION = "0.1.0"
HARD_FAIL = {"SC02", "SC10"}
CLEARED_STATUSES = frozenset({"PASS", "N-A"})

SKIP_DIRS = {
    ".git",
    ".openzeppelin",
    "artifacts",
    "broadcast",
    "cache",
    "coverage",
    "dist",
    "lib",
    "node_modules",
    "out",
    "typechain",
}

CATEGORIES = [
    ("SC01", "SC01 Access Control Vulnerabilities", "access-control-missing-detector; Slither"),
    ("SC02", "SC02 Business Logic Vulnerabilities", "this gate; erc4626-vault-inflation-audit; exact-output-inverse-rounding-audit"),
    ("SC03", "SC03 Price Oracle Manipulation", "spot-price-as-oracle-audit; oracle-report-future-timestamp-bound-audit; oracle-quorum-and-collateral-depth-audit"),
    ("SC04", "SC04 Flash-Loan-Facilitated Attacks", "erc4626-vault-inflation-audit; cap-bypassed-by-donation-audit; Slither"),
    ("SC05", "SC05 Lack of Input Validation", "Slither"),
    ("SC06", "SC06 Unchecked External Calls", "Slither"),
    ("SC07", "SC07 Arithmetic Errors", "dimensional-analysis-unit-mismatch-audit; exact-output-inverse-rounding-audit; sign-flip-cast-direction-reversal-audit"),
    ("SC08", "SC08 Reentrancy Attacks", "this gate; Slither"),
    ("SC09", "SC09 Integer Overflow and Underflow", "Slither"),
    ("SC10", "SC10 Proxy & Upgradeability Vulnerabilities", "this gate; delegatecall-only-actions-direct-call-audit; the key check; Slither"),
]

AUTH_RE = re.compile(
    r"(only[A-Z][A-Za-z0-9_]*|auth|authorized|requiresAuth|restricted|"
    r"hasRole\s*\(|_checkRole\s*\(|AccessControl|Ownable|"
    r"msg\.sender\s*==|_msgSender\(\)\s*==|owner\(\)|"
    r"require\s*\([^;]*(owner|admin|role|guardian|keeper|upgrader|governance))",
    re.IGNORECASE | re.DOTALL,
)

MUTATION_RE = re.compile(
    r"(\b\w+\s*(?:\[[^\]]+\])?\s*=|\+\+|--|\.push\s*\(|\.pop\s*\(|"
    r"\bdelete\s+|_mint\s*\(|_burn\s*\(|_transfer\s*\(|safeTransfer\s*\(|"
    r"transferFrom\s*\(|transfer\s*\()"
)

EXTERNAL_CALL_RE = re.compile(
    r"(\.call\s*\{?|\bcall\s*\(|delegatecall\s*\(|staticcall\s*\(|"
    r"safeTransfer\s*\(|transferFrom\s*\(|transfer\s*\()"
)

ECONOMIC_NAME_RE = re.compile(
    r"(deposit|withdraw|mint|burn|swap|settle|claim|bridge|execute|pay|"
    r"redeem|liquidate|harvest|rebalance)",
    re.IGNORECASE,
)

BUSINESS_GUARD_RE = re.compile(
    r"(amount\s*[!<>=]=?\s*0|assets\s*[!<>=]=?\s*0|shares\s*[!<>=]=?\s*0|"
    r"deadline|expires|slippage|minOut|maxLoss|minShares|maxDeviation|"
    r"stale|staleness|depeg|circuit|breaker|pause|whenNotPaused|cap|limit|"
    r"invariant|nonReentrant)",
    re.IGNORECASE,
)

ORACLE_RE = re.compile(r"(oracle|priceFeed|latestRoundData|getPrice|price\()", re.IGNORECASE)
ORACLE_GUARD_RE = re.compile(
    r"(updatedAt|answeredInRound|stale|staleness|heartbeat|maxDelay|"
    r"maxDeviation|depeg|circuit|breaker|pause|whenNotPaused)",
    re.IGNORECASE,
)


@dataclass
class Evidence:
    file: str
    line: int
    snippet: str
    reason: str

    def to_json(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet.strip()[:220],
            "reason": self.reason,
        }


@dataclass
class FunctionDef:
    name: str
    signature: str
    body: str
    start_line: int
    file: Path

    @property
    def public_or_external(self) -> bool:
        return bool(re.search(r"\b(public|external)\b", self.signature))

    @property
    def view_or_pure(self) -> bool:
        return bool(re.search(r"\b(view|pure)\b", self.signature))

    @property
    def mutates(self) -> bool:
        return not self.view_or_pure and bool(MUTATION_RE.search(self.body))

    @property
    def has_auth(self) -> bool:
        return bool(AUTH_RE.search(self.signature) or AUTH_RE.search(self.body[:1200]))


def strip_comments_preserve_lines(text: str) -> str:
    def block_repl(match: re.Match) -> str:
        return "\n" * match.group(0).count("\n")

    text = re.sub(r"/\*.*?\*/", block_repl, text, flags=re.DOTALL)
    return re.sub(r"//.*", "", text)


def line_no(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def snippet_at(text: str, line: int) -> str:
    lines = text.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def solidity_files(root: Path) -> list[Path]:
    files = []
    for path in root.rglob("*.sol"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        files.append(path)
    return sorted(files)


def find_matching_brace(text: str, open_index: int) -> int | None:
    depth = 0
    for idx in range(open_index, len(text)):
        char = text[idx]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return idx
    return None


def parse_functions(path: Path, root: Path) -> list[FunctionDef]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    text = strip_comments_preserve_lines(raw)
    funcs: list[FunctionDef] = []
    pattern = re.compile(r"\b(function\s+\w+|constructor|fallback|receive)\b[^{;]*[{;]", re.DOTALL)
    for match in pattern.finditer(text):
        sig = match.group(0)
        if sig.rstrip().endswith(";"):
            continue
        open_idx = text.find("{", match.start(), match.end())
        if open_idx < 0:
            continue
        close_idx = find_matching_brace(text, open_idx)
        if close_idx is None:
            continue
        name_match = re.search(r"\bfunction\s+(\w+)", sig)
        if name_match:
            name = name_match.group(1)
        elif "constructor" in sig:
            name = "constructor"
        elif "fallback" in sig:
            name = "fallback"
        else:
            name = "receive"
        funcs.append(
            FunctionDef(
                name=name,
                signature=sig,
                body=text[open_idx + 1 : close_idx],
                start_line=line_no(text, match.start()),
                file=path.relative_to(root),
            )
        )
    return funcs


def add_evidence(bucket: dict[str, list[Evidence]], sc: str, ev: Evidence) -> None:
    bucket.setdefault(sc, []).append(ev)


def scan_files(root: Path, files: Iterable[Path]) -> tuple[dict[str, list[Evidence]], dict[str, list[Evidence]], int]:
    fail: dict[str, list[Evidence]] = {}
    review: dict[str, list[Evidence]] = {}
    file_count = 0

    for path in files:
        file_count += 1
        raw = path.read_text(encoding="utf-8", errors="replace")
        rel = str(path.relative_to(root))
        text = strip_comments_preserve_lines(raw)
        funcs = parse_functions(path, root)

        upgradeable = bool(
            re.search(
                r"(UUPSUpgradeable|Initializable|_authorizeUpgrade|upgradeToAndCall|upgradeTo\s*\()",
                text,
            )
        )

        if upgradeable:
            constructors = [f for f in funcs if f.name == "constructor"]
            has_disable = any("_disableInitializers" in f.body for f in constructors)
            if not constructors or not has_disable:
                line = constructors[0].start_line if constructors else 1
                add_evidence(
                    fail,
                    "SC10",
                    Evidence(
                        rel,
                        line,
                        snippet_at(raw, line),
                        "Upgradeable implementation cues found without constructor calling _disableInitializers().",
                    ),
                )

        for func in funcs:
            sig_body = f"{func.signature}\n{func.body}"
            line = func.start_line
            snippet = snippet_at(raw, line)

            if func.name == "_authorizeUpgrade":
                if not func.has_auth:
                    add_evidence(
                        fail,
                        "SC10",
                        Evidence(
                            rel,
                            line,
                            snippet,
                            "UUPS _authorizeUpgrade lacks obvious access-control modifier or require.",
                        ),
                    )
                continue

            if func.name.lower() == "initialize" and func.public_or_external:
                has_init_guard = bool(re.search(r"\b(initializer|reinitializer\s*\()", func.signature))
                if not has_init_guard and not func.has_auth:
                    add_evidence(
                        fail,
                        "SC10",
                        Evidence(
                            rel,
                            line,
                            snippet,
                            "Public/external initialize lacks initializer/reinitializer or visible auth modifier/require.",
                        ),
                    )
                elif has_init_guard and not func.has_auth:
                    add_evidence(
                        review,
                        "SC10",
                        Evidence(
                            rel,
                            line,
                            snippet,
                            "Initializer lacks visible auth; safe only with atomic proxy initialization and disabled implementation.",
                        ),
                    )

            reinit_match = re.search(r"\breinitializer\s*\(\s*(\d+)\s*\)", func.signature)
            if reinit_match and func.public_or_external and not func.has_auth:
                add_evidence(
                    fail,
                    "SC10",
                    Evidence(
                        rel,
                        line,
                        snippet,
                        "Public/external reinitializer lacks obvious access control.",
                    ),
                )

            if func.public_or_external and func.mutates and not func.has_auth:
                add_evidence(
                    review,
                    "SC01",
                    Evidence(
                        rel,
                        line,
                        snippet,
                        "Public/external state-mutating function lacks obvious auth; confirm whether intended public flow.",
                    ),
                )

            if func.public_or_external and ECONOMIC_NAME_RE.search(func.name) and func.mutates:
                has_value_movement = bool(
                    re.search(r"(safeTransfer|transferFrom|transfer\s*\(|_mint|_burn|call\s*\{)", sig_body)
                )
                if has_value_movement and not BUSINESS_GUARD_RE.search(sig_body):
                    add_evidence(
                        fail,
                        "SC02",
                        Evidence(
                            rel,
                            line,
                            snippet,
                            "Economic state-changing flow moves value without visible amount/deadline/slippage/pause/cap/invariant guard.",
                        ),
                    )
                elif not BUSINESS_GUARD_RE.search(sig_body):
                    add_evidence(
                        review,
                        "SC02",
                        Evidence(
                            rel,
                            line,
                            snippet,
                            "Economic state-changing flow has no visible business-logic guard; manual invariant review required.",
                        ),
                    )

            if ORACLE_RE.search(sig_body) and not ORACLE_GUARD_RE.search(sig_body):
                add_evidence(
                    fail,
                    "SC02",
                    Evidence(
                        rel,
                        line,
                        snippet,
                        "Oracle/price-sensitive logic lacks visible staleness/depeg/deviation/circuit-breaker guard.",
                    ),
                )
                add_evidence(
                    review,
                    "SC03",
                    Evidence(
                        rel,
                        line,
                        snippet,
                        "Oracle and price integration requires staleness, depeg, and circuit-breaker review.",
                    ),
                )

            call_match = EXTERNAL_CALL_RE.search(func.body)
            if call_match:
                after_call = func.body[call_match.end() :]
                if MUTATION_RE.search(after_call):
                    add_evidence(
                        review,
                        "SC08",
                        Evidence(
                            rel,
                            line,
                            snippet,
                            "Function appears to write state or transfer value after an external call; check CEI/reentrancy guard.",
                        ),
                    )

        reinit_versions = sorted({int(m.group(1)) for m in re.finditer(r"\breinitializer\s*\(\s*(\d+)\s*\)", text)})
        if reinit_versions:
            expected = set(range(2, max(reinit_versions) + 1))
            missing = sorted(expected.difference(reinit_versions))
            if missing:
                first = re.search(r"\breinitializer\s*\(\s*(\d+)\s*\)", text)
                line = line_no(text, first.start()) if first else 1
                add_evidence(
                    review,
                    "SC10",
                    Evidence(
                        rel,
                        line,
                        snippet_at(raw, line),
                        f"Reinitializer version sequence has gap(s): {missing}; verify migration ordering.",
                    ),
                )

    return fail, review, file_count


def severity_for(sc: str, status: str) -> str:
    if status == "FAIL":
        return "critical" if sc == "SC10" else "high"
    if status == "NEEDS-REVIEW":
        return "medium" if sc in {"SC01", "SC02", "SC03", "SC08", "SC10"} else "low"
    return "info"


def notes_for(sc: str, status: str) -> str:
    notes = {
        "SC01": "Access-control regex findings are advisory; the access-control detector, Slither and manual role review own the deep pass.",
        "SC02": "SC02 was elevated in OWASP 2026. A review result blocks because business-logic gaps can materially affect DeFi protocols.",
        "SC03": "Oracle manipulation review must include staleness, depeg, and circuit-breaker controls.",
        "SC04": "Flash-loan amplification needs scenario review; this gate does not model attack capital.",
        "SC05": "Input-validation depth is delegated to Slither/manual audit.",
        "SC06": "Unchecked external-call depth is delegated to Slither/manual audit.",
        "SC07": "Arithmetic depth belongs to the unit-mismatch, inverse-rounding and cast-direction checks and to manual review.",
        "SC08": "State-write-after-external-call is a heuristic reentrancy prompt, not an exploit proof.",
        "SC09": "Overflow/underflow coverage depends on compiler version, unchecked blocks, and Slither.",
        "SC10": "SC10 is new in OWASP 2026. UUPS/proxy repos block on upgrade authorization and initializer safety.",
    }
    if status == "N-A":
        return "No Solidity files or no in-scope category signals found."
    return notes[sc]


def build_findings(root: Path) -> tuple[dict, int]:
    files = solidity_files(root)
    fail, review, file_count = scan_files(root, files)
    categories = []

    for sc, category, owner in CATEGORIES:
        fail_evidence = fail.get(sc, [])
        review_evidence = review.get(sc, [])
        if fail_evidence:
            status = "FAIL"
            evidence = fail_evidence + review_evidence[:5]
        elif review_evidence:
            status = "NEEDS-REVIEW"
            evidence = review_evidence
        elif file_count == 0:
            status = "N-A"
            evidence = []
        elif sc == "SC10" and not any("SC10" in bucket for bucket in (fail, review)):
            status = "N-A"
            evidence = []
        else:
            status = "PASS"
            evidence = []

        signal_word = "signal" if len(evidence) == 1 else "signals"
        signal_verb = "needs" if len(evidence) == 1 else "need"
        categories.append(
            {
                "id": sc,
                "category": category,
                "why": (
                    f"The {category} coverage row found {len(evidence)} source {signal_word} that {signal_verb} "
                    f"review. {notes_for(sc, status)}"
                    if evidence
                    else (
                        f"The {category} coverage row found no source signal with this lightweight "
                        f"gate. {notes_for(sc, status)}"
                    )
                ),
                "status": status,
                "severity": severity_for(sc, status),
                "gate_blocking": sc in HARD_FAIL and status == "FAIL",
                "covered_by": owner,
                "evidence": [ev.to_json() for ev in evidence[:12]],
                "notes": notes_for(sc, status),
            }
        )

    counts: dict[str, int] = {}
    for row in categories:
        counts[row["status"]] = counts.get(row["status"], 0) + 1

    findings = [row for row in categories if row["status"] not in CLEARED_STATUSES]
    cleared = [row for row in categories if row["status"] in CLEARED_STATUSES]
    hard_fails = [row["id"] for row in categories if row["gate_blocking"]]
    output = {
        "schema": "openwatch.findings.v1",
        "tool": TOOL,
        "tool_version": VERSION,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "repo_path": str(root),
        "source": {
            "name": "OWASP Smart Contract Top 10: 2026",
            "url": "https://scs.owasp.org/sctop10/",
            "snapshot": "2026-06-25",
            "verified": "2026-06-25",
        },
        "gate_policy": {
            "hard_fail_categories": sorted(HARD_FAIL),
            "exit_nonzero_on": "Any SC02 or SC10 row with status FAIL",
            "risk_context": [
                "compiler version and IR pipeline bugs",
                "oracle staleness and depeg controls",
                "signature replay protection",
            ],
        },
        "status": "error" if file_count == 0 else ("fail" if hard_fails else "pass"),
        "summary": {
            "gate_result": "FAIL" if hard_fails else "PASS",
            "solidity_files_scanned": file_count,
            "hard_fail_categories": hard_fails,
            "counts_by_status": counts,
        },
        "categories": categories,
        "findings": findings,
        "cleared": cleared,
        "errors": ["no Solidity files found"] if file_count == 0 else [],
    }
    if file_count == 0:
        return output, 2
    return output, 1 if hard_fails else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OWASP SC Top 10 2026 coverage gate")
    parser.add_argument("repo", help="Repository path to scan")
    args = parser.parse_args(argv)

    root = Path(args.repo).expanduser().resolve()
    output, exit_code = build_findings(root)
    output = display_paths(output, root, args.repo)
    print(json.dumps(output, indent=2, sort_keys=False))
    return exit_code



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
