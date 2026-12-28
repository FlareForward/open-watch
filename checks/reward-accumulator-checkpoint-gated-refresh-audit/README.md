# Reward Accumulator Checkpoint-Gated Refresh Audit

## What it catches

This check finds reward, fee, and per-share accumulators that increase from a live-balance-minus-checkpoint value when at least one reachable source path can exit without refreshing that checkpoint after the subtraction.

## How to run

```sh
python3 checks/reward-accumulator-checkpoint-gated-refresh-audit/check.py <path-to-solidity-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The reader uses standard-library source structure and bounded direct-call expansion. It does not model full compiler control flow, deep call chains, assembly, indirect calls, cross-file inheritance, or runtime feasibility. The selftest uses static checks over the local fixtures.

## Source

This rule is an original structural check; no single public write-up is its source.
