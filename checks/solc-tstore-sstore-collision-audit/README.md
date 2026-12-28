# Solidity transient and persistent store collision check

## What it catches

This read-only check finds projects that can be exposed to the Solidity via-IR cache-key collision between transient and persistent storage clears. A high finding requires a compiler pinned in the affected 0.8.28 through 0.8.33 range, via-IR, transient storage, and same-typed transient and persistent values that are both cleared. Floating compiler ranges and incomplete condition sets are reported at lower severity.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/solc-tstore-sstore-collision-audit/check.py <path-to-solidity-folder>
```

The command reads Solidity and common build configuration files, including Foundry's `foundry.toml`, and prints one JSON document.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- The emitted IR, assembly, or bytecode at the clearing sites.
- The exact compiler and settings used for already deployed bytecode unless they are present in the scanned tree.
- Transient or persistent writes hidden behind generated code or unusual assembly wrappers.
- Compiler-backed confirmation. The self-test checks source and configuration indicators without invoking a compiler.

## Source

Source: the Solidity compiler bug registry entry [`SOL-2026-1`](https://github.com/ethereum/solidity/blob/develop/docs/bugs.json).
