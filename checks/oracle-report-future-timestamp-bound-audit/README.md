# Oracle report future timestamp bound check

## What it catches

This read-only check finds signed report consumers that use a report time with price, settlement, liquidation, or position accounting but do not visibly reject future timestamps or enforce per-key ordering. A staleness floor alone does not establish that an accepted report is not future-dated.

## How to run

```sh
python3 checks/oracle-report-future-timestamp-bound-audit/check.py <path-to-solidity-folder>
```

Add `--report <path>` to write the same JSON report to that exact path. Missing parent folders are created.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Key custody, signer compromise, or signature authorization errors.
- Time fields named outside the check's source vocabulary.
- Guards hidden in inherited code, external contracts, or complex helper chains.
- Proof that a future-dated report can reach a profitable state transition.

## Source

Source: [OWASP Smart Contract Top 10, price oracle manipulation](https://owasp.org/www-project-smart-contract-top-10/2025/en/src/SC02-price-oracle-manipulation.html).
