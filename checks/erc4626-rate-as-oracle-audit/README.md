# ERC-4626 Rate-As-Oracle Audit

## What it catches

This check follows Slither IR data flow from live ERC-4626 share-rate reads such as `convertToAssets`, `previewRedeem`, and hand-built `totalAssets / totalSupply` calculations into price, collateral, borrowing, liquidation, and LTV uses. It reports an unguarded path and raises the severity when the same valuation also combines a Chainlink answer.

## How to run

```sh
python3 checks/erc4626-rate-as-oracle-audit/check.py <solidity-file-or-folder>
```

Add `--enforce` to exit 1 for findings or scan errors. The check needs Slither and a local solc. It looks for Slither first through `OPENWATCH_SLITHER_PYTHON`, then the running Python, then the Python shebang of `slither` on `PATH`; it looks for solc first through `OPENWATCH_SOLC`, then `solc` on `PATH`, solc-select artifacts, the home svm folder, and the macOS Foundry svm folder. `pip install slither-analyzer` installs Slither. Slither is a separate tool under its own copyleft license (see https://github.com/crytic/slither), installed by the user; nothing from it is part of this repository.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This is a structural prefilter, not a proof of exploitability. It can miss behavior hidden behind unresolved external calls, assembly, proxy wiring, or unusual helper flows, and it cannot establish that a vault rate is economically manipulable. A recognized smoothing or bounds helper can also require manual review to confirm that it constrains the vault rate rather than only another feed.

## Source

The rule follows the share-price manipulation risk described in the [OpenZeppelin ERC-4626 documentation](https://docs.openzeppelin.com/contracts/5.x/erc4626) and applies it to downstream valuation consumers.
