# ERC-4626 Vault Inflation Audit

## What it catches

This check reports first-depositor and donation-driven inflation exposure when a user-controlled deposit reaches proportional share accounting and share issuance without a virtual offset, dead-share seeding, or minimum-initial-deposit guard. Its load-bearing evidence comes from Slither structure rather than identifier text.

## How to run

```sh
python3 checks/erc4626-vault-inflation-audit/check.py <solidity-file-or-folder>
```

Add `--enforce` to exit 1 for findings or scan errors. The check needs Slither and a local solc. It looks for Slither through `OPENWATCH_SLITHER_PYTHON`, then the running Python, then the Python shebang of `slither` on `PATH`; it looks for solc through `OPENWATCH_SOLC`, then `solc` on `PATH`, solc-select artifacts, the home svm folder, and the macOS Foundry svm folder. `pip install slither-analyzer` installs Slither. Slither is a separate tool under its own copyleft license (see https://github.com/crytic/slither), installed by the user; nothing from it is part of this repository.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check does not prove practical donation size, rounding impact, asset behavior, initialization ordering, or downstream oracle use. Assembly, external accounting, nonstandard issuance, and application-specific mitigations can cause false alarms or misses.

## Source

The rule follows the inflation-attack analysis and defenses documented in the [OpenZeppelin ERC-4626 guide](https://docs.openzeppelin.com/contracts/5.x/erc4626).
