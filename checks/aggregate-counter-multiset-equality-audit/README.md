# Aggregate counter multiset equality check

## What it catches

This read-only check finds functions that compare two identifier collections by incrementing and decrementing one scalar counter, then checking only the net balance. Equal totals do not prove that every identifier appears the same number of times on both sides.

## How to run

```sh
python3 checks/aggregate-counter-multiset-equality-audit/check.py <path-to-solidity-folder>
```

Use `--enforce` to exit nonzero on a high finding. Add `--report <path>` to write the same JSON report to that exact path, creating missing parent folders.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Loops split across helpers or callers.
- Assembly-level counters, weighted multiplicities, or parser-hostile generated code.
- Exploitability, caller control, or whether omitted identifiers create value.
- Files excluded as build output, dependencies, or non-source artifacts.

## Source

Source: [Verichains analysis of aggregate identifier accounting](https://blog.verichains.io/p/lien-finance-hack-analysis).
