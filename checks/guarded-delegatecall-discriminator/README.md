# Guarded Delegatecall Discriminator

## What it catches

This check reports a `delegatecall` whose destination is derived from caller-controlled input without a dominating destination constraint. It stays silent for immutable or constant destinations, trusted storage or registry lookups, destination membership gates, and equality checks against a trusted stored address; a caller-role gate alone does not make an arbitrary destination safe.

## How to run

```sh
python3 checks/guarded-delegatecall-discriminator/check.py <solidity-file-or-folder>
```

Add `--enforce` to exit 1 for findings or scan errors. The check needs Slither and a local solc. It looks for Slither first through `OPENWATCH_SLITHER_PYTHON`, then the running Python, then the Python shebang of `slither` on `PATH`; it looks for solc first through `OPENWATCH_SOLC`, then `solc` on `PATH`, solc-select artifacts, the home svm folder, and the macOS Foundry svm folder. `pip install slither-analyzer` installs Slither. Slither is a separate tool under its own copyleft license (see https://github.com/crytic/slither), installed by the user; nothing from it is part of this repository.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check follows Solidity-visible Slither IR and cannot prove the safety of destination code, upgrade governance, storage layout, or behavior hidden in assembly and unresolved external calls. Complex aliases and indirect constraints can cause false alarms or misses, and a trusted stored destination can later become unsafe through code outside the analyzed compilation unit.

## Source

The rule refines the delegatecall risk described by [SWC-112: Delegatecall to Untrusted Callee](https://swcregistry.io/docs/SWC-112/).
