#!/usr/bin/env python3
"""Self-test for uniswap-v4-hook-audit/check.py.

Cells:
  1. vuln_min_findings    -- VulnHook.sol yields >= 4 findings.
  2. vuln_rule_coverage   -- VulnHook findings cover rules 1, 3, 4, 6.
  3. vuln_severity_map    -- every finding carries the declared severity for its rule.
  4. safe_zero_findings   -- SafeHook.sol (real FP control) yields ZERO findings.
  5. mutation_applied     -- stripping onlyPoolManager from SafeHook changed the source.
  6. mutation_rule1_fires -- the mutated SafeHook copy triggers UNRESTRICTED-CALLBACK
                             (proves rule 1 is non-vacuous, not passing by accident).
  7. envelope_detector_key -- output envelope uses `detector` key and has NO `gate` key
                             (Solidity-audit sub-family shape).
  8. vuln_status_review    -- VulnHook (findings > 0) reports status == review-needed.
  9. safe_status_pass      -- SafeHook (0 findings) reports status == pass.
 10. missing_path_error    -- a nonexistent target reports status == error and exits nonzero.
 11. empty_folder_error    -- a folder with no Solidity reports status == error and exits nonzero.

Exit 0 on PASS, non-zero on FAIL. Prints a per-cell PASS/FAIL table.
Writes only a temporary mutated fixture copy inside this check directory.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
FIXTURES = HERE / "fixtures"

EXPECTED_SEVERITY = {
    "UNRESTRICTED-CALLBACK": "high",
    "UNTRUSTED-POOL": "medium",
    "DELTA-SETTLEMENT": "high",
    "CROSS-CALLBACK-STATE": "medium",
    "PERMISSION-BIT-MISMATCH": "medium",
    "EXIT-BLOCKING-DEPENDENCY": "high",
    "TIMING-MISMATCH": "medium",
}

REQUIRED_VULN_RULES = {
    "UNRESTRICTED-CALLBACK",
    "DELTA-SETTLEMENT",
    "CROSS-CALLBACK-STATE",
    "EXIT-BLOCKING-DEPENDENCY",
}


def run_detector_raw(target: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(CHECK), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )


def run_detector(target: Path) -> dict:
    proc = run_detector_raw(target)
    if proc.returncode != 0:
        raise RuntimeError(f"check.py exited {proc.returncode}: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def main() -> int:
    cells: list[tuple[str, bool, str]] = []

    def cell(name: str, passed: bool, detail: str) -> None:
        cells.append((name, passed, detail))

    vuln_doc = run_detector(FIXTURES / "VulnHook.sol")
    vuln_findings = vuln_doc["findings"]
    vuln_rules = {f["rule"] for f in vuln_findings}

    cell(
        "vuln_min_findings",
        len(vuln_findings) >= 4,
        f"{len(vuln_findings)} findings (need >= 4)",
    )
    missing = sorted(REQUIRED_VULN_RULES - vuln_rules)
    cell(
        "vuln_rule_coverage",
        not missing,
        "covers rules 1,3,4,6" if not missing else f"missing rules: {missing}",
    )
    bad_sev = [
        (f["rule"], f["severity"])
        for f in vuln_findings
        if EXPECTED_SEVERITY.get(f["rule"]) != f["severity"]
    ]
    cell(
        "vuln_severity_map",
        not bad_sev,
        "all severities match rule spec" if not bad_sev else f"mismatches: {bad_sev}",
    )

    safe_doc = run_detector(FIXTURES / "SafeHook.sol")
    safe_findings = safe_doc["findings"]
    cell(
        "safe_zero_findings",
        len(safe_findings) == 0,
        "0 findings on FP control"
        if not safe_findings
        else f"{len(safe_findings)} FP(s): {sorted({f['rule'] for f in safe_findings})}",
    )

    # Mutation cell: strip onlyPoolManager from callback declarations only
    # (the modifier definition itself is preserved) and require rule 1 to fire.
    safe_src = (FIXTURES / "SafeHook.sol").read_text(encoding="utf-8")
    mutated_src = re.sub(
        r"(function\s+\w+\s*\([^{;]*?)\bonlyPoolManager\b",
        r"\1",
        safe_src,
        flags=re.S,
    )
    cell(
        "mutation_applied",
        mutated_src != safe_src,
        "onlyPoolManager stripped from function headers"
        if mutated_src != safe_src
        else "mutation regex removed nothing",
    )

    mutated_rules: set[str] = set()
    if mutated_src != safe_src:
        with tempfile.TemporaryDirectory(dir=HERE) as tmpdir:
            mutated_path = Path(tmpdir) / "MutatedSafeHook.sol"
            mutated_path.write_text(mutated_src, encoding="utf-8")
            mutated_doc = run_detector(mutated_path)
            mutated_rules = {f["rule"] for f in mutated_doc["findings"]}
    cell(
        "mutation_rule1_fires",
        "UNRESTRICTED-CALLBACK" in mutated_rules,
        f"mutated copy fired: {sorted(mutated_rules) or ['nothing']}",
    )

    # Family-shape envelope cells.
    has_detector = vuln_doc.get("detector") == "uniswap-v4-hook-audit"
    no_gate = "gate" not in vuln_doc
    cell(
        "envelope_detector_key",
        has_detector and no_gate,
        "detector key present, no gate key"
        if (has_detector and no_gate)
        else f"detector={vuln_doc.get('detector')!r}, gate_present={'gate' in vuln_doc}",
    )
    cell(
        "vuln_status_review",
        vuln_doc.get("status") == "review-needed" and len(vuln_findings) > 0,
        f"status={vuln_doc.get('status')!r} with {len(vuln_findings)} findings",
    )
    cell(
        "safe_status_pass",
        safe_doc.get("status") == "pass" and len(safe_findings) == 0,
        f"status={safe_doc.get('status')!r} with {len(safe_findings)} findings",
    )

    missing_proc = run_detector_raw(HERE / "does-not-exist-xyz.sol")
    missing_status = None
    try:
        missing_status = json.loads(missing_proc.stdout).get("status")
    except (ValueError, json.JSONDecodeError):
        pass
    cell(
        "missing_path_error",
        missing_status == "error" and missing_proc.returncode != 0,
        f"status={missing_status!r}, exit={missing_proc.returncode}",
    )

    with tempfile.TemporaryDirectory() as empty_dir:
        empty_proc = run_detector_raw(Path(empty_dir))
    empty_doc = json.loads(empty_proc.stdout)
    cell(
        "empty_folder_error",
        empty_doc.get("status") == "error"
        and empty_proc.returncode != 0
        and "no Solidity files found" in empty_doc.get("errors", []),
        f"status={empty_doc.get('status')!r}, exit={empty_proc.returncode}, errors={empty_doc.get('errors')!r}",
    )

    width = max(len(name) for name, _, _ in cells)
    print(f"{'cell'.ljust(width)}  result  detail")
    print(f"{'-' * width}  ------  ------")
    for name, passed, detail in cells:
        print(f"{name.ljust(width)}  {'PASS' if passed else 'FAIL'}    {detail}")

    failed = [name for name, passed, _ in cells if not passed]
    print()
    if failed:
        print(f"SELFTEST FAIL ({len(failed)}/{len(cells)} cells failed: {failed})")
        return 1
    print(f"SELFTEST PASS ({len(cells)}/{len(cells)} cells)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
