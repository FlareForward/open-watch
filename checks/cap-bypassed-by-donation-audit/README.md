# Cap Bypassed by Donation Audit

## What it catches

This check finds asset-entry caps that guard mint, deposit, supply, or stake paths while direct asset transfers can still raise raw-balance-derived share value used by collateral or borrowing logic. A finding requires a cap path, donation-sensitive accounting, and at least one value-consuming path without a recognized cap recheck or internal-accounting defense.

## How to run

```sh
python3 checks/cap-bypassed-by-donation-audit/check.py <path-to-solidity-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The reader follows helpers, modifiers, and inheritance only within one file. Imported controllers, proxy wiring, unusual entry names, nonstandard balance APIs, delegated arithmetic, complex dispatch, and economic prerequisites still require manual tracing. A result with no match is not a safety conclusion.

## Source

This rule is an original structural check; no single public write-up is its source.
