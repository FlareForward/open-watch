# Replay-key unauthenticated field binding check

## What it catches

This read-only check finds replay or nullifier keys that include calldata or memory values not bound by the proof, signature, or authenticated root that authorizes the action. An unbound field can vary while the authorization remains valid, producing a fresh replay key for the same authority.

## How to run

```sh
python3 checks/replay-key-unauthenticated-field-binding-audit/check.py <path-to-solidity-folder>
```

Use `--pretty` for indented JSON. Use `--enforce` to exit nonzero when a high-severity finding is present.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Replay protection that does not use a visible mapping or hash key.
- Authentication performed in assembly, generated code, or opaque external helpers.
- Full proof-system semantics or whether an unbound field is attacker-controlled.
- Cross-contract state and replay domains that are not present in the scanned source.

## Source

Source: [the included replay-key incident note](references/harmony-2026-08-12.md) and a [public incident analysis](https://www.quillaudits.com/blog/hack-analysis/harmony-receipt-replay-exploit).
