# Asymmetric paired-path invariant guard check

## What it catches

This read-only check compares inverse value paths such as mint and redeem, deposit and withdraw, or wrap and unwrap. It reports pairs where one side checks a live price, peg, freshness, slippage, or bounds invariant while the sibling path trusts a hardcoded par value or omits the same guard.

## How to run

```sh
python3 checks/asymmetric-paired-path-invariant-guard-audit/check.py <path-to-solidity-folder>
```

Add `--report <path>` to write the same JSON report to that exact path. Missing parent folders are created.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Nonstandard inverse pairs with unusual names and no shared accounting signal.
- Guards implemented only in external contracts or deep helper chains.
- Pool depth, oracle quality, reachability, or economic profitability.
- Rounding and proportional-contribution bugs that do not depend on guard asymmetry.

## Source

Source: [OWASP Smart Contract Top 10, business logic vulnerabilities](https://owasp.org/www-project-smart-contract-top-10/2025/en/src/SC03-logic-errors.html).
