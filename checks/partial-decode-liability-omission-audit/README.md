# Partial-Decode Liability Omission Audit

## What it catches

This check uses the Solidity compiler AST to find positional tuple omissions and struct projections that retain asset-side values while dropping debt or liability data before a backing, collateral, net-asset-value, solvency, or surplus calculation. It follows direct local, return-value, and internal-call dataflow into those accounting sinks.

## How to run

```sh
python3 checks/partial-decode-liability-omission-audit/check.py <solidity-file-or-folder>
```

Add `--human` for a text report or `--enforce` to exit 1 for findings, input errors, compilation errors, or an unmeasured scan.

The check needs a local solc. It looks first at `OPENWATCH_SOLC`, then on `PATH`, then in solc-select artifacts, the home svm folder, and the macOS Foundry svm folder. Set `OPENWATCH_SOLC` to one executable or a folder of solc binaries to use only that location.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check does not prove economic impact, runtime reachability, imported behavior, proxy wiring, or that names accurately describe financial meaning. It covers direct AST dataflow shapes and can miss assembly, complex aliases, callbacks, and flows through unavailable code. It reads Foundry remappings and common project include folders, but an import that still cannot be resolved makes the file an error, never clean. A clean result applies only to files that compiled successfully.

## Source

This rule is an original structural check; no single public write-up is its source.
