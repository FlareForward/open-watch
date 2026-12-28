# Magnitude-Dispatched Polymorphic Parameter Audit

## What it catches

This check finds public or external Solidity functions that compare one caller-controlled number with a supply, count, identifier, or threshold and then treat the same number as different semantic types on value-moving branches. It separately calls out branches that combine fungible-value movement with token-identifier movement.

## How to run

```sh
python3 checks/magnitude-dispatched-polymorphic-parameter-audit/check.py <solidity-file-or-folder>
```

Add `--human` for detailed text records or `--enforce` to exit 1 for a high-severity finding or scan error.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This is a lexical source check. It does not prove runtime reachability, imported behavior, economic impact, or the meaning of a numeric threshold. Commented source excerpts are inspected, so vendored examples can also produce review leads. The self-test uses generated fixtures only.

## Source

Source: [DeFiHackLabs pull request 1253](https://github.com/SunWeb3Sec/DeFiHackLabs/pull/1253), which documents the public incident shape that motivated the rule.
