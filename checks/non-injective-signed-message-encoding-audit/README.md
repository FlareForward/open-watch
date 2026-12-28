# Non-Injective Signed-Message Encoding Audit

## What it catches

This check finds signed digests built from packed or manually concatenated data with adjacent dynamic-length fields. Two different logical tuples can then serialize to the same bytes, allowing a valid signature for one tuple to authorize another. The check follows local aliases and helpers that return a digest into common signature-verification calls.

## How to run

```sh
python3 checks/non-injective-signed-message-encoding-audit/check.py <path-to-solidity-folder>
```

Add `--enforce` to exit nonzero when a high finding is present.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check does not report standard `abi.encode`, packed encodings with at most one dynamic field, individually hashed dynamic fields, or ambiguous hashes that never reach a recognized signature sink. It does not compile Solidity, prove attacker control, model arbitrary interprocedural flow, or decode assembly precisely.

## Source

Solidity ABI packed-mode warning: https://docs.soliditylang.org/en/latest/abi-spec.html#non-standard-packed-mode. The motivating public incident is the July 2026 Wanchain Cardano-BNB bridge exploit described by BlockSec Phalcon.
