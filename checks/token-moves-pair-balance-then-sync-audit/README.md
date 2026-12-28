# Token Moves Pair Balance Then Sync Audit

## What it catches

This check reports externally reachable paths that debit an AMM pair's token balance outside the pair's own swap or burn accounting and then force that pair to update its cached reserves with `sync()`. It follows internal helpers and distinguishes owner-only migrations, pair-side burns, unrelated pair updates, and debit-only or sync-only paths.

## How to run

```sh
python3 checks/token-moves-pair-balance-then-sync-audit/check.py <solidity-file-or-folder>
```

Add `--enforce` to exit 1 for findings or scan errors. The check needs Slither and a local solc. It looks for Slither through `OPENWATCH_SLITHER_PYTHON`, then the running Python, then the Python shebang of `slither` on `PATH`; it looks for solc through `OPENWATCH_SOLC`, then `solc` on `PATH`, solc-select artifacts, the home svm folder, and the macOS Foundry svm folder. `pip install slither-analyzer` installs Slither. Slither is a separate tool under its own copyleft license (see https://github.com/crytic/slither), installed by the user; nothing from it is part of this repository.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check does not prove exploitability, available pool liquidity, or the full economics of a reserve collapse. Assembly, unresolved external calls, unusual token accounting, or complex aliases can cause false alarms or misses, so each finding still needs manual path and impact review.

## Source

The rule is grounded in the reserve-update behavior specified by [Uniswap V2 Pair](https://docs.uniswap.org/contracts/v2/reference/smart-contracts/pair#sync).
