# Guarded Ledger Debit Mismatch Audit

## What it catches

This check finds unchecked subtraction from one unsigned balance ledger when the dominating sufficiency guard reads a different balance ledger at the same key. It also reports unchecked balance debits with no visible balance guard.

## How to run

```sh
python3 checks/guarded-ledger-debit-mismatch-audit/check.py <path-to-solidity-folder>
```

Add `--enforce` to return a nonzero exit code when a high-severity mismatch is found.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The reader handles same-file Solidity declarations and function bodies. Cross-file inheritance, runtime call wiring, assembly, and guards hidden behind complex helpers can fall outside its view. Internal helper findings may need caller-level confirmation.

## Source

Source: [the included incident note](references/cosmos-evm-2026-08.md).

This rule is an original structural check; no single public write-up is its source.
