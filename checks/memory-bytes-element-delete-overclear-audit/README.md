# Memory bytes element delete check

## What it catches

This read-only check finds `delete value[index]` when `value` appears to be a dynamic `bytes` array in memory. Solidity compilers through 0.8.36 can clear the whole 32-byte word starting at that element when using the legacy evmasm code generator. The upstream severity is low/medium, the bug does not affect `--via-ir`, and Solidity 0.8.37 fixes it.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/memory-bytes-element-delete-overclear-audit/check.py <path-to-solidity-folder>
```

The default output is JSON. Add `--human` for a text report. Add `--enforce` to exit 1 for a finding, unresolved candidate, or error while keeping the upstream severity unchanged.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.
- A pragma floor at or above the fixed compiler version is reported under `cleared`, with a `why` sentence and no `verdict`; it is not included in `findings` or the finding count.

## What it does not catch

This is a syntax-based check. It cannot resolve types across files, follow inheritance, evaluate build matrices, prove which compiler version built a contract, or confirm the data location of an aliased variable. It reports candidates for review, not confirmed vulnerabilities, and keeps unresolved candidates separate from the clean count.

## Source

Source: the Solidity compiler bug registry entry [`SOL-2026-5`, `MemoryByteArrayElementDeleteClearsWholeWord`](https://github.com/ethereum/solidity/blob/develop/docs/bugs.json).
