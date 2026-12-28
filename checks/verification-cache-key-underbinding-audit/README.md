# Verification cache key underbinding check

## What it catches

This read-only check finds positive verification caches where a cache hit returns success but the cache key omits an input consumed by the real verification. It distinguishes an accepting cache hit from a replay guard whose hit rejects the action.

## How to run

```sh
python3 checks/verification-cache-key-underbinding-audit/check.py <path-to-solidity-folder>
```

Use `--human` for readable output. Use `--enforce` to exit nonzero on a high finding or analysis error.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Arbitrary key-builder helpers, assembly-only derivations, or keys built in external libraries.
- Complete interprocedural flow, inheritance, compilation, or runtime cache lifetime.
- Exploitability, attacker control, transaction construction, or economic impact.
- Non-Solidity implementations.

## Source

Source: [Elements cache-key binding fix](https://github.com/ElementsProject/elements/commit/c26d719c29a40da280a825b25657e9c3d8bc7d99).
