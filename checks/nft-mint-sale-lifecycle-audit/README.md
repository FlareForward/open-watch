# NFT mint and sale lifecycle check

## What it catches

This read-only check finds five risky shapes in capped NFT mints, fixed-price sales, and lot sales: variable mints whose cap check omits the quantity, payable mints without a price-times-quantity check, sensitive setters without a recognized caller guard, mint paths without a recognized one-way lifecycle gate, and initialization functions that appear callable more than once. The setter and lifecycle findings are review prompts at `INFO`; the cap, payment, and initialization findings are `HIGH`.

## How to run

```sh
python3 checks/nft-mint-sale-lifecycle-audit/check.py <path-to-solidity-folder>
```

Use `--repo <path>` instead of the positional path for an explicit recursive repository scan.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The parser works within one source file. It does not resolve inherited or imported modifiers, guards hidden in helper calls, cap checks split across helpers, or payment checks performed by another function.

The access check deliberately credits any modifier, including an empty or non-authorization modifier. This accepted under-flag is pinned by `EmptyNamedModifier.sol`. It recognizes direct caller checks, `_msgSender()`, and one local alias, but not assert-based checks, two-step aliases, opaque helper calls, or an if/else form whose revert is in the else branch. Those missed guard forms can produce `INFO` review prompts. The lifecycle rule treats a boolean set and cleared within one function as a mutex, not a one-way sale flag.

A clean result means these source shapes were not recognized. It is not proof that mint accounting, authorization, payment, or initialization is safe.

## Source

Source: [OpenZeppelin guidance for writing upgradeable contracts](https://docs.openzeppelin.com/upgrades-plugins/writing-upgradeable).
