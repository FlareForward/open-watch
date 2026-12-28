# Sign-flip cast direction reversal check

## What it catches

This read-only check finds unguarded signedness changes or integer narrowing casts whose result reaches a transfer, directional accounting update, or sign-based branch. It focuses on cases where a large positive magnitude can wrap or truncate into a value that reverses credit, debit, or transfer direction.

## How to run

```sh
python3 checks/sign-flip-cast-direction-reversal-audit/check.py <path-to-solidity-folder>
```

Add `--report <path>` to write the same JSON report to that exact path. Missing parent folders are created.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- General integer conversion hazards that do not reach a directional sink.
- Attacker control, reachability, or economic impact.
- Bounds enforced through complex helpers or interprocedural data flow.
- Generated code and parser-hostile syntax outside the structural patterns.

## Source

Source: [Solidity explicit conversions](https://docs.soliditylang.org/en/latest/types.html#explicit-conversions).
