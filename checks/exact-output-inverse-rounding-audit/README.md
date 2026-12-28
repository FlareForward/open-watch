# Exact-Output Inverse Rounding Audit

## What it catches

This check finds exact-output paths that reverse-compute the required input with fixed-point math but enforce only a nonzero test, caller limit, or upper ratio. It also reports reserve-floor constants that are used only by configuration functions while public paths can reduce the related balance.

## How to run

```sh
python3 checks/exact-output-inverse-rounding-audit/check.py <solidity-file-or-folder>
```

Use `--human` for a compact text report, `--json` to select JSON explicitly, or `--enforce` to exit 1 for high-severity findings.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The lightweight parser does not prove inheritance-aware reachability or follow exact-output values through arbitrary wrappers and cross-function flows. It deliberately leaves paths with an unclassified input guard for manual review rather than guessing. Findings are leads, not exploit verdicts.

## Source

Source: [Balancer governance account of the fixed-point rounding incident](https://forum.balancer.fi/t/bip-930-distribution-of-recovered-funds-from-balancer-v1-august-31st-2026-exploit/7111).
