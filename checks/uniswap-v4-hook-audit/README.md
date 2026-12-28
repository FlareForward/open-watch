# Uniswap v4 hook check

## What it catches

This read-only check finds seven risky patterns in Solidity contracts that implement Uniswap v4 hooks: callbacks without a PoolManager caller check, untrusted pool routing, unsettled balance math, state shared across callbacks without a nesting guard, permission bits that disagree with callback bodies, dependencies that can block liquidity removal, and pre-swap values used as if they were post-swap values. Findings identify code that needs review; they do not prove that an exploit is possible.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/uniswap-v4-hook-audit/check.py <path-to-solidity-folder>
```

The command reads Solidity files and prints one JSON document. It does not change the target.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- The check uses regular expressions and light structural parsing. It does not compile the code, build an abstract syntax tree, or resolve types and inheritance across files.
- Unusual caller checks, inherited modifiers, proxy dispatch, and assembly checks can be missed or reported incorrectly.
- Pool validation and reentrancy protection are recognized by common words. A check that uses different words can be reported, while an ineffective guard with familiar words can be missed.
- Permission matching reads named `Hooks.Permissions` values. It does not decode permission bits from an address or understand positional struct values.
- A clean result does not prove that a hook is safe.

## Source

Source: [Trail of Bits, "Building secure Uniswap v4 hooks"](https://blog.trailofbits.com/2026/07/30/building-secure-uniswap-v4-hooks/).
