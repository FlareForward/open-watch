# Proof success custody binding check

## What it catches

This read-only check finds proof-gated withdrawals and release paths where verifier success is treated as recipient authorization. It reports value-moving calls whose recipient comes from calldata, proof bytes, decoded public inputs, or assembly without an independent binding to stored deposit or claim ownership.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/proof-success-custody-binding-audit/check.py <path-to-solidity-folder>
```

Add `--self-test` to run the two bundled reference fixtures.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Correctness of a zero-knowledge verifier, Merkle proof, or signature implementation.
- Recipient bindings performed through complex helper contracts or storage aliases.
- Authorization supplied by modifiers or libraries whose meaning cannot be resolved from the function text.
- Proof that a reported path is exploitable.

## Source

Source: [the included incident note](references/aztec-2026-06-17-postmortem.md) and [the stored-recipient control](references/positive-recipient-binding.sol).

This rule is an original structural check; no single public write-up is its source.
