# Permit Signature Verification Audit

## What it catches

This check finds permit-shaped functions that recover a signer and grant allowance without the full EIP-2612 guard set. It reports missing recovered-signer binding or zero-address rejection, missing signature-malleability handling, late nonce consumption, and unchecked deadlines. It also reports a cached domain separator with no chain-ID re-derivation path.

## How to run

```sh
python3 checks/permit-signature-verification-audit/check.py <path-to-solidity-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check is a lexical prefilter. Confirm exploitability by tracing digest construction, recovery helper semantics, nonce consumption, signer binding, approval writes, and revert behavior across every helper. A clean result does not prove full EIP-2612 compliance.

## Source

EIP-2612: https://eips.ethereum.org/EIPS/eip-2612. OpenZeppelin ECDSA reference: https://docs.openzeppelin.com/contracts/5.x/api/utils/cryptography. The motivating public incident is the Lixir Finance entry dated 2026-06-25 in the SlowMist Hacked archive.
