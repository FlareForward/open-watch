# NAV-Inclusive Decommissioned Component Audit

## What it catches

This check finds vault and aggregator components whose inflows can be disabled while the same component remains in a live external valuation loop. The dangerous state is a component that no longer accepts deposits but still contributes externally derived value to net asset value or share pricing.

## How to run

```sh
python3 checks/nav-inclusive-decommissioned-component-audit/check.py <path-to-solidity-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The reader does not follow registries hidden in libraries, generated code, assembly, cross-file inheritance, or off-chain valuation. It suppresses several common withdrawal-only and maintenance-loop shapes, but a manual trace must confirm whether a reported component can still affect pricing.

## Source

This rule is an original structural check; no single public write-up is its source.
