# Self-Referential Slippage Bound Audit

## What it catches

This check finds minimum-output and slippage bounds derived from the same local quote or price value used to size a trade. A percentage bound can look strict while only checking the trade against its own already-derived amount instead of an independent reference.

## How to run

```sh
python3 checks/self-referential-slippage-bound-audit/check.py <path-to-solidity-folder>
```

Use `--human` for concise text. Add `--enforce` to exit 1 when high-severity findings are present.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check follows local data flow only. It does not resolve inheritance, external helper implementations, or whether a quoted price is independently manipulation-resistant. Caller-supplied bounds, distinct oracle reads, and stored floors are intentionally treated as independent. Every positive fixture is self-authored, so the fixtures prove internal consistency rather than external truth against separately retrieved source.

The LiquidityVestingConvert exploit on BNB Chain showed this self-referential bound shape.

## Source

Public incident analysis: https://crypto.training/hacks/2026-09-beatxswapvestingoracle/.
