# SafeCast Asymmetry in Solvency Valuation Audit

## What it catches

This check finds valuation, collateral, settlement, liquidation, and solvency calculations where an unchecked narrowing cast taints an operand before the final result is passed through a checked `SafeCast`. The mixed boundary can make a truncated input look protected because the last cast is checked.

## How to run

```sh
python3 checks/safecast-asymmetry-in-solvency-valuation-audit/check.py <solidity-file-or-folder>
```

Use `--human` for text, `--json` for JSON, or `--enforce` to exit 1 when a high or critical finding is present.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check follows local lexical data flow within one function. It does not prove runtime ranges, inheritance, imported library behavior, or cross-function propagation. Width-bounded source types and common address-conversion idioms are excluded. The self-test uses synthetic fixtures only, including fixtures that verify the excluded-folder rule.

## Source

Source: [Solidity explicit conversion rules](https://docs.soliditylang.org/en/latest/types.html#explicit-conversions) and [OpenZeppelin SafeCast documentation](https://docs.openzeppelin.com/contracts/5.x/api/utils#SafeCast).
