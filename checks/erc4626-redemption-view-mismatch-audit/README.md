# ERC-4626 Redemption View Mismatch Audit

## What it catches

This check finds externally reported realizable-value paths that value an ERC-4626 share balance with `convertToAssets` or `convertToShares` rate math even though redemption fees may reduce the assets returned. It follows local assignments, named and unnamed returns, typed aliases, struct fields, and local helper summaries before reporting a mismatch.

## How to run

```sh
python3 checks/erc4626-redemption-view-mismatch-audit/check.py <path-to-solidity-folder>
```

Use `--compact` for single-line JSON. Add `--enforce` to return a nonzero exit when findings or scan errors are reported.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This is a lexical screen, not proof. Dynamic dispatch, missing source, ambiguous overloads, and unresolved external wrappers can remain unknown. A finding can be safe when the underlying vault is durably fee-free, but that condition must be checked manually. Compare the same shares with `previewRedeem`, including fees, rounding, withdrawal queues, and asynchronous redemption.

## Source

ERC-4626: https://eips.ethereum.org/EIPS/eip-4626.
