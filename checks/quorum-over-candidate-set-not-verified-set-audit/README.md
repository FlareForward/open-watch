# Quorum over candidate set check

## What it catches

This read-only check finds quorum gates that compare a threshold with an eligible signer population, submitted signature array length, or approval counter that was not dominated by signer-membership or signature-validity checks. Such a guard can measure candidates rather than verified participation.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/quorum-over-candidate-set-not-verified-set-audit/check.py <path-to-solidity-folder>
```

Add `--enforce` to exit 1 on a high-severity finding and exit 3 when no meaningful quorum candidate was scanned.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Full Solidity type resolution, inheritance, or symbolic execution.
- Whether a threshold was initialized safely or can be changed by an unsafe role.
- Signature semantics hidden behind unknown helper names.
- Proof that a reported mismatch is reachable or exploitable.

## Source

Source: [the included quorum incident note](references/harmony-quorum-2026-08-12.md) and a [public incident analysis](https://www.quillaudits.com/blog/hack-analysis/harmony-receipt-replay-exploit).
