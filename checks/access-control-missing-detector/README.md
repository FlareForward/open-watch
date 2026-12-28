# Access Control Missing Detector

## What it catches

This check uses Slither structure to find public or external state-changing functions that lack authorization despite an ownership or role convention, plus unguarded setters of global protocol configuration when the contract has no convention at all. It distinguishes administrative state from caller-scoped balances and per-asset ownership so ordinary permissionless paths are less likely to be reported. A boolean authorization call to a contract address held in storage, an immutable, or a constant counts as a guard when it receives `msg.sender` and every false-result path reverts before a storage write.

## How to run

```sh
python3 checks/access-control-missing-detector/check.py <solidity-file-or-folder>
```

Add `--human` for compact text or `--enforce` to exit 1 for findings or scan errors. The check needs Slither and a local solc. It looks for Slither first through `OPENWATCH_SLITHER_PYTHON`, then the running Python, then the Python shebang of `slither` on `PATH`; it looks for solc first through `OPENWATCH_SOLC`, then `solc` on `PATH`, solc-select artifacts, the home svm folder, and the macOS Foundry svm folder. `pip install slither-analyzer` installs Slither. Slither is a separate tool under its own copyleft license (see https://github.com/crytic/slither), installed by the user; nothing from it is part of this repository.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check does not prove which functions should be privileged, and it can miss authorization implemented through unusual external calls, assembly, proxy wiring, or application-specific invariants. A delegated check against a caller-supplied contract address does not count, and a call whose true result reverts is treated as a deny-list rather than authorization. It deliberately suppresses many caller-scoped and asset-scoped writes, so a privileged action disguised as a permissionless flow can be missed. One-shot initialization checks and value-sanity checks are not treated as authorization.

## Source

The rule implements the missing-authorization class described by [SWC-105: Unprotected Ether Withdrawal](https://swcregistry.io/docs/SWC-105/) and generalizes it to privileged state mutation.
