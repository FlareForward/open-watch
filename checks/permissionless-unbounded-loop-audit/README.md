# Permissionless unbounded loop check

## What it catches

This read-only check finds dynamic state arrays that any caller can grow and later state-changing functions that iterate over the full array without a caller-supplied cap, constant bound, numeric bound, or bounded break. The result is a liveness risk: enough cheap entries can make the later function exceed the block gas limit even when value accounting remains correct.

## How to run

```sh
python3 checks/permissionless-unbounded-loop-audit/check.py <path-to-solidity-folder>
```

JSON is the default. Use `--human` for the text report; `--json` remains accepted as a no-op. The check exits `1` when findings are present, `2` on a scan error, and `0` when covered source was scanned without a finding.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check ignores `view` and `pure` enumeration, fixed-size arrays, gated growth, and loops visibly bounded by a parameter, constant, literal, or guarded break. It reads one file at a time and does not follow cross-contract calls, so growth performed through another contract can be missed. A clean result is not proof of liveness.

The fixtures cover both vulnerable loops and safe controls:

| Target | Expected | Result |
|---|---|---|
| two vulnerable fixtures | two findings | two findings |
| five safe controls | no findings | no findings |

## Source

Source: [Solidity security guidance on gas limits and loops](https://docs.soliditylang.org/en/latest/security-considerations.html#gas-limit-and-loops).
