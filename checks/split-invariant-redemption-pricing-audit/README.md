# Split-Invariant Redemption Pricing Audit

## What it catches

This check finds state-changing redemption paths that price a payout as the average of reserve- or supply-derived reads taken before and after the same state change. That midpoint can make one large redemption pay differently from the same amount split across several calls.

## How to run

```sh
python3 checks/split-invariant-redemption-pricing-audit/check.py <path-to-solidity-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check uses regular expressions and light structural parsing. It does not compile Solidity or resolve inheritance, cross-file helper calls, unusual library math, or assembly. A midpoint can be harmless for a linear price, while unusual helper names can hide a harmful average. Snapshot, checkpoint, cumulative, integral, and time-weighted vocabulary suppresses a finding and therefore needs manual confirmation. The mutation selftest writes its temporary copy in a system temporary folder.

## Source

The public USM stablecoin incident on Ethereum is cataloged by SlowMist Hacked: https://hacked.slowmist.io/.
