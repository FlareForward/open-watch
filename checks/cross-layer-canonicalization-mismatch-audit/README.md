# Cross-layer canonicalization mismatch check

## What it catches

This read-only check finds public or external Solidity functions that decode a raw bytes payload into an array, select one entry, and reach a value-moving effect without requiring one canonical entry. Picking the first or last duplicate can make two parsers assign different meanings to the same payload.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/cross-layer-canonicalization-mismatch-audit/check.py <path-to-solidity-folder>
```

The compatibility flags `--solc-version` and `--include-none` are accepted. The check reads source directly and does not invoke a compiler.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Semantic differences that can only be found by comparing two codebases or client implementations.
- Complex aliases, helper calls, assembly parsers, inherited guards, and effects hidden behind opaque calls.
- Duplicate precedence bugs that do not use a decoded Solidity array.
- Compiler-backed confirmation. The self-test checks the source patterns in the fixtures without compiling them.

## Source

Source: ["Technical Postmortem: Bridge Incident, Recovery and Remediation"](https://syscoin.org/news/technical-postmortem-syscoin-bridge-incident-recovery-and-remediation).
