# Spot price as oracle check

## What it catches

This read-only check finds pool reserve, slot, quote, or pool-balance values that flow into lending limits, collateral value, share pricing, liquidation conditions, or other value-moving paths without a visible time-weighted, cumulative-price, external-feed, staleness, or deviation guard.

## How to run

```sh
python3 checks/spot-price-as-oracle-audit/check.py <path-to-solidity-folder>
```

JSON is the default. `--human` prints a compact report, `--json` selects JSON explicitly, and `--solc-version <version>` is retained for command compatibility. The check reads source and does not invoke a compiler.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Complete data flow through external contracts, inheritance, assembly, or complex aliases.
- Pool manipulation feasibility, liquidity depth, transaction ordering, or economic impact.
- Vault conversion rates with no pool spot read.
- Compiler-backed confirmation. The self-test uses static source fixtures and does not compile them.

## Source

Source: [OWASP Smart Contract Top 10, price oracle manipulation](https://owasp.org/www-project-smart-contract-top-10/2025/en/src/SC02-price-oracle-manipulation.html).
