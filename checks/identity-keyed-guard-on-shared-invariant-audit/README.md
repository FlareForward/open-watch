# Identity-Keyed Guard On A Shared Invariant Audit

## What it catches

This check finds block-number or timestamp guards stored per `tx.origin`, `msg.sender`, or address parameter when the guarded path reads shared state such as pool reserves, spot price, total supply, contract balance, an oracle, or a global accumulator. A second identity can have a fresh memo while the shared state is still changed.

## How to run

```sh
python3 checks/identity-keyed-guard-on-shared-invariant-audit/check.py <path-to-solidity-folder>
```

Use `--human` for readable text. Add `--enforce` to exit 1 for high-severity findings or error statuses.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

A per-user guard is correct when it protects only that user's state, and a single contract-wide guard does not have this key-scope mismatch. The check uses shared price or reserve reads only as evidence of scope; it does not decide whether the price source itself is safe. For `msg.sender`, the finding applies only when callers can rotate while the protected state remains shared.

The founding SpiralHookV2 incident occurred on Ethereum at block `25974146`.

## Source

The SpiralHookV2 incident is cataloged in the SlowMist Hacked archive: https://hacked.slowmist.io/. Uniswap v4 hook documentation: https://docs.uniswap.org/contracts/v4/concepts/hooks.
