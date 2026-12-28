# Verified and consumed set cardinality check

## What it catches

This read-only check finds proof, Merkle, and attestation consumers that verify one set of items but let a separate caller-influenced count control settlement. It reports functions where a proof signal, a divergent loop bound, and a value-moving or state-changing action appear together, while suppressing loops bounded by the verified array's own length or by an explicit clamp to that length.

## How to run

```sh
python3 checks/fdc-consumer-cardinality-mismatch-audit/check.py <path-to-solidity-folder>
```

Use `--repo <path>` for an explicit recursive repository scan.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This is a structural source prefilter, not a proof-system analysis. It does not prove that a caller can insert extra slots, that skipped slots affect accounting, or that the proof's public inputs have a particular meaning. It can miss values propagated through helper functions, inheritance, assembly, or aliases outside the enclosing function. Every finding needs a manual trace from the proof-committed count through the settlement loop and value movement.

The self-test uses source fixtures only and needs no compiler or network. It also mutates the proof-call classifier in a temporary copy to confirm that the positive fixture depends on that rule.

## Source

Source: [public analysis of a proof and settlement cardinality mismatch](https://www.cryptotimes.io/2026/06/15/slowmist-details-root-cause-of-2-19m-aztec-connect-exploit/).
