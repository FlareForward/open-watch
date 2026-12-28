# Foundry expectRevert trailing-data check

## What it catches

This read-only check finds Foundry tests whose expected revert data contains excess custom-error arguments, suspicious partial-revert values, or explicitly appended trailing bytes. These shapes could match too loosely before Forge 1.8.3. It also reads repository and local Forge version signals so a finding is not treated as fixed merely because one version source is new enough.

## How to run

```sh
python3 checks/forge-expectrevert-vacuous-match-gate/check.py <path-to-repository>
```

JSON is the default. `--json` is accepted as a no-op and `--human` prints the text report. Use `--forge-version X.Y.Z` for deterministic version context. Use `--enforce` to exit `1` on a `HIGH` finding or toolchain error.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This check cannot prove that a test passed vacuously. It does not run the test suite, perform full Solidity semantic analysis, resolve aliases for the cheatcode object, or prove that a manually computed four-byte value is a selector. The confirmation step is to run the affected tests on Forge 1.8.3 or newer and inspect any changed failures.

Custom-error declarations in dependency folders are indexed for arity, but findings are emitted only from non-dependency Foundry test files.

## Source

Source: [Foundry 1.8.3 release notes](https://github.com/foundry-rs/foundry/releases/tag/v1.8.3).
