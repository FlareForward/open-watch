# Order lifecycle terminal-state nonexclusivity check

## What it catches

This read-only check finds pairs of settlement, cancellation, refund, withdrawal, and fulfillment paths that can release value tied to the same order, listing, auction, bid, or escrow record without both paths consuming a shared lifecycle latch before payout.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/order-lifecycle-terminal-state-nonexclusivity/check.py <path-to-solidity-folder>
```

Add `--report <path>` to write the same JSON report to that exact path. Missing parent folders are created.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Lifecycle protections implemented only in inherited modifiers or opaque internal helpers.
- Complete escrow solvency, role authorization, or reentrancy analysis.
- Terminal paths whose record relationship cannot be recovered from source structure.
- Proof that a reported pair can both be reached for the same record.

## Source

Source: [OWASP Smart Contract Top 10, business logic vulnerabilities](https://owasp.org/www-project-smart-contract-top-10/).
