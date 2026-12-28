# Cross-chain message variant discriminator check

## What it catches

This read-only check finds value-releasing Solidity paths that authenticate attacker-supplied bytes, decode those same bytes into a structured message, and use the decoded value without constraining its variant, kind, flag, version, class, or similar discriminator. Authentication can prove who committed the bytes without proving that the decoded object is the message kind expected by the payout branch.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/cross-chain-message-variant-discriminator-audit/check.py <path-to-solidity-folder>
```

The command prints JSON and exits 2 when a high-severity finding is present.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Interprocedural flows split across contracts or opaque helper libraries.
- Complex generated parsers and multi-step inline assembly data flow.
- Discriminator constants declared only in another file.
- Proof that a reported path is exploitable or that a clean path is safe.

## Source

Source: [EIP-712](https://eips.ethereum.org/EIPS/eip-712), which defines typed structured data and domain separation used by the safe controls.
