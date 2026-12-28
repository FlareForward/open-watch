#!/usr/bin/env python3
"""Selftest for the split-invariant redemption pricing check.

Cells:
  1. vuln_fires           -- VulnDefund.sol yields >= 1 HIGH SPLIT-INVARIANT-PRICING finding.
  2. vuln_location        -- that finding lands in defund() at the average-expression line.
  3. safe_snapshot_silent -- SafeSnapshot.sol (single up-front snapshot)  -> 0 findings.
  4. safe_integral_silent -- SafeIntegral.sol (curve integral / cumulative) -> 0 findings.
  5. safe_erc4626_silent  -- SafeErc4626.sol (plain convertToAssets share rate) -> 0 findings.
  6. probe_underscore_avg_fires    -- ProbeUnderscoreAvg.sol (violation via `_avg()` helper) fires HIGH.
  7. probe_underscore_avg_location -- that finding lands in redeem() at the `_avg(...)` line.
  8. benign_average_silent         -- ProbeBenignAverage.sol (`averageBlockTime` var, not a call) -> 0 findings.
  9. missing_path_errors  -- a nonexistent target -> status "error", non-zero exit (never silent pass).
 10. mutation_applied     -- SafeSnapshot is transformed to re-read + average post-mutation.
 11. mutation_fires       -- the mutated SafeSnapshot copy NOW fires (proves the SafeSnapshot
                             suppression is load-bearing, and the detector is non-vacuous).

Exit 0 on PASS, non-zero on FAIL. Prints a per-cell PASS/FAIL table.
Writes the temporary mutated fixture copy under the system temporary directory.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
DETECT = HERE / "check.py"
FIXTURES = HERE / "fixtures"


def run_detector(target: Path) -> tuple[dict, int]:
    proc = subprocess.run(
        [sys.executable, str(DETECT), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    doc = json.loads(proc.stdout) if proc.stdout.strip() else {}
    return doc, proc.returncode


def main() -> int:
    cells: list[tuple[str, bool, str]] = []

    def cell(name: str, passed: bool, detail: str) -> None:
        cells.append((name, passed, detail))

    # --- VulnDefund must fire ------------------------------------------------
    vuln_doc, vuln_rc = run_detector(FIXTURES / "VulnDefund.sol")
    vuln_findings = vuln_doc.get("findings", [])
    high_split = [
        f
        for f in vuln_findings
        if f.get("id") == "SPLIT-INVARIANT-PRICING" and f.get("severity") == "high"
    ]
    cell(
        "vuln_fires",
        len(high_split) >= 1 and vuln_doc.get("status") == "review-needed",
        f"{len(high_split)} HIGH finding(s), status={vuln_doc.get('status')!r}",
    )

    # Correct function + line: the average expression lives in defund().
    src = (FIXTURES / "VulnDefund.sol").read_text(encoding="utf-8")
    # the CODE line (not the doc comment that also names the operands)
    avg_line = next(
        (
            i + 1
            for i, ln in enumerate(src.splitlines())
            if "ethOut = usmToBurn" in ln and "(sellPriceNow + sellPriceAfter)" in ln
        ),
        -1,
    )
    loc_ok = any(
        f.get("function") == "defund" and f.get("line") == avg_line for f in high_split
    )
    cell(
        "vuln_location",
        loc_ok,
        f"finding at defund():{avg_line}" if loc_ok else f"expected defund():{avg_line}, "
        f"got {[(f.get('function'), f.get('line')) for f in high_split]}",
    )

    # --- Safe controls must be silent ---------------------------------------
    for fixture, cellname in (
        ("SafeSnapshot.sol", "safe_snapshot_silent"),
        ("SafeIntegral.sol", "safe_integral_silent"),
        ("SafeErc4626.sol", "safe_erc4626_silent"),
    ):
        doc, _ = run_detector(FIXTURES / fixture)
        fs = doc.get("findings", [])
        cell(
            cellname,
            len(fs) == 0 and doc.get("status") == "pass",
            "0 findings, status=pass"
            if not fs
            else f"{len(fs)} FP(s): {[f.get('id') for f in fs]}",
        )

    # --- Underscore-prefixed helper remains covered --------------------------
    probe_doc, _ = run_detector(FIXTURES / "ProbeUnderscoreAvg.sol")
    probe_findings = probe_doc.get("findings", [])
    probe_high = [
        f
        for f in probe_findings
        if f.get("id") == "SPLIT-INVARIANT-PRICING" and f.get("severity") == "high"
    ]
    cell(
        "probe_underscore_avg_fires",
        len(probe_high) >= 1 and probe_doc.get("status") == "review-needed",
        f"{len(probe_high)} HIGH finding(s), status={probe_doc.get('status')!r}",
    )

    probe_src = (FIXTURES / "ProbeUnderscoreAvg.sol").read_text(encoding="utf-8")
    probe_line = next(
        (
            i + 1
            for i, ln in enumerate(probe_src.splitlines())
            if "assetsOut = sharesToBurn * _avg(pricePre, pricePost)" in ln
        ),
        -1,
    )
    probe_loc_ok = any(
        f.get("function") == "redeem" and f.get("line") == probe_line
        for f in probe_high
    )
    cell(
        "probe_underscore_avg_location",
        probe_loc_ok,
        f"finding at redeem():{probe_line}"
        if probe_loc_ok
        else f"expected redeem():{probe_line}, "
        f"got {[(f.get('function'), f.get('line')) for f in probe_high]}",
    )

    # --- Negative guard: benign `averageBlockTime` var must NOT over-match ----
    benign_doc, _ = run_detector(FIXTURES / "ProbeBenignAverage.sol")
    benign_findings = benign_doc.get("findings", [])
    cell(
        "benign_average_silent",
        len(benign_findings) == 0 and benign_doc.get("status") == "pass",
        "0 findings, status=pass"
        if not benign_findings
        else f"{len(benign_findings)} FP(s): {[f.get('id') for f in benign_findings]}",
    )

    # --- Missing path must error, never silent-pass -------------------------
    miss_doc, miss_rc = run_detector(HERE / "does-not-exist-xyz.sol")
    cell(
        "missing_path_errors",
        miss_doc.get("status") == "error" and miss_rc != 0,
        f"status={miss_doc.get('status')!r}, exit={miss_rc}",
    )

    # --- Mutation: make SafeSnapshot re-read + average post-mutation ---------
    safe_src = (FIXTURES / "SafeSnapshot.sol").read_text(encoding="utf-8")
    mutated_src = re.sub(
        r"assetsOut\s*=\s*\(shares \* price\) / 1e18;",
        (
            "uint256 sharesAfter = totalShares - shares;\n"
            "        uint256 priceAfter = (totalAssets * 1e18) / sharesAfter;\n"
            "        assetsOut = shares * (price + priceAfter) / 2 / 1e18;"
        ),
        safe_src,
    )
    cell(
        "mutation_applied",
        mutated_src != safe_src,
        "post-mutation re-read + average injected"
        if mutated_src != safe_src
        else "mutation regex matched nothing",
    )

    mutated_fires = False
    mutated_status = None
    if mutated_src != safe_src:
        with tempfile.TemporaryDirectory() as tmpdir:
            mpath = Path(tmpdir) / "MutatedSafeSnapshot.sol"
            mpath.write_text(mutated_src, encoding="utf-8")
            mdoc, _ = run_detector(mpath)
            mfindings = mdoc.get("findings", [])
            mutated_status = mdoc.get("status")
            mutated_fires = any(f.get("id") == "SPLIT-INVARIANT-PRICING" for f in mfindings)
    cell(
        "mutation_fires",
        mutated_fires,
        f"mutated copy fired (status={mutated_status})"
        if mutated_fires
        else "mutated copy did NOT fire -- detector may be vacuous",
    )

    # --- report --------------------------------------------------------------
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
