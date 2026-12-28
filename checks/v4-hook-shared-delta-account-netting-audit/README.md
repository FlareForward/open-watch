# Uniswap v4 shared-delta account netting check

## What it catches

This read-only check finds hook callback paths that can reach shared-account settlement actions such as `TAKE_PAIR`, `CLOSE_CURRENCY`, `CLEAR_OR_TAKE`, `SWEEP`, `SETTLE_PAIR`, or open-delta `TAKE`. These actions can consume the router or position manager account's net delta for the current unlock, so a callback path may let one participant's credit offset another participant's debt.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/v4-hook-shared-delta-account-netting-audit/check.py <path-to-solidity-folder>
```

Add `--human` for text output. Add `--enforce` to exit 1 when a high-severity finding is present.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- The check follows direct calls inside one contract to a fixed depth. It does not resolve inheritance, libraries, delegate calls, or dynamic dispatch.
- A finding does not prove that the account is shared or that the path runs inside another participant's unlock.
- Unusual access checks and settlement wrappers can be missed.
- A clean result does not prove that settlement accounting is safe.

## Source

Source: [Uniswap v4 periphery source](https://github.com/Uniswap/v4-periphery), including its action and delta-settlement implementations.
