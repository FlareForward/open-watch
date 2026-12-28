# Oracle Quorum and Collateral Depth Audit

## What it catches

This check reports three structural risks: dynamic price aggregation without a source-count or divergence guard, a current price written into a same-flow state-changing outcome without a prior-value or time guard, and per-asset collateral factors that reach borrowing capacity without a distinct depth, volume, or supply bound.

## How to run

```sh
python3 checks/oracle-quorum-and-collateral-depth-audit/check.py <solidity-file-or-folder>
```

Add `--human` for compact text or `--enforce` to exit 1 for findings or scan errors. The check needs Slither and a local solc. It looks for Slither first through `OPENWATCH_SLITHER_PYTHON`, then the running Python, then the Python shebang of `slither` on `PATH`; it looks for solc first through `OPENWATCH_SOLC`, then `solc` on `PATH`, solc-select artifacts, the home svm folder, and the macOS Foundry svm folder. `pip install slither-analyzer` installs Slither. Slither is a separate tool under its own copyleft license (see https://github.com/crytic/slither), installed by the user; nothing from it is part of this repository.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check cannot inspect unresolved external contracts, assembly, dynamically chosen implementations, or off-chain safeguards. It can miss price division hidden in helpers, storage-array observations, tuple-return spot liquidation, compound writes, and block-number delays. It may over-trust weak timestamp comparisons, inequality checks that do not impose a useful bound, or unrelated per-asset mappings, and it does not prove that observations are independent or that depth values use sound economic units. Complex aliases, recursion, and branch feasibility can cause both false alarms and misses; a silent result is only a screen, not an all-clear.

## Source

The rule is informed by the oracle-security considerations in the [Chainlink data feeds documentation](https://docs.chain.link/data-feeds) and the collateral-factor risk model described in the [Compound v2 documentation](https://docs.compound.finance/v2/comptroller/).
