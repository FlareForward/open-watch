# Dimensional analysis unit mismatch check

## What it catches

This read-only check finds arithmetic that may combine incompatible token, share, price, rate, decimal, wad, ray, or basis-point units. It also flags live reads of an external token's decimals when the returned scale is used in value math as though it were immutable.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/dimensional-analysis-unit-mismatch-audit/check.py <path-to-solidity-folder>
```

The command prints one JSON document and exits nonzero when a medium-or-higher review site is found.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Semantic units that cannot be inferred from source names, arithmetic, and nearby conversion calls.
- Cross-contract return units without their interface or implementation in the scanned text.
- Whether an external token's decimals are actually mutable or upgradeable.
- Proof that a reported arithmetic expression is exploitable.

## Source

Source: [Trail of Bits, "Spotting issues in DeFi with dimensional analysis"](https://blog.trailofbits.com/2026/03/24/spotting-issues-in-defi-with-dimensional-analysis/).
