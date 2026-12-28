# Transfer Hook Reserve Desync Audit

## What it catches

This check finds ERC-20 transfer hooks and reachable helpers that mint, burn, or directly debit an AMM pair balance in ways that can separate the pair's cached reserves from its actual token balance. It also reports missing zero-value guards, mutable transfer multipliers, and externally reachable pair-burn paths followed by `sync()`.

## How to run

```sh
python3 checks/transfer-hook-reserve-desync-audit/check.py <path-to-solidity-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check is a lexical prefilter and can miss callback chains, inherited hooks, expanded modifiers, and pair aliases assembled dynamically. Access control alone does not clear a pair-burn-and-sync finding; reachability and reserve effects still need review. The `hybrid-token-ledger-desync-audit` covers dual token ledgers, the `dimensional-analysis-unit-mismatch-audit` covers static unit errors, and the `guarded-ledger-debit-mismatch-audit` covers mismatched internal ledgers. Vault conversion flaws, re-entry, and general access-control weaknesses are separate review areas.

## Source

Public incident summaries: https://www.cryptotimes.io/2026/06/18/little-boy-plus-loses-377k-after-exploit-targets-minting-bug/ and https://hacked.slowmist.io/.
