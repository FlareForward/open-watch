# ERC-4626 Aggregator NAV Donation Audit

## What it catches

This check finds aggregator vaults that sum live external valuations into net asset value and may count directly donated or stale-marked value. It raises the priority when deposit and redemption paths use the same live value without a snapshot, cooldown, reentrancy guard, or same-block boundary.

## How to run

```sh
python3 checks/erc4626-aggregator-nav-donation-audit/check.py <path-to-solidity-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This source-level reader does not prove that a direct transfer changes a deployed component's real accounting, that a stale rate is reachable, or that deposit and redemption ordering is exploitable. Confirm those facts across the full deployment. The selftest uses only the two local fixtures bundled here.

## Source

This rule is an original structural check; no single public write-up is its source.
