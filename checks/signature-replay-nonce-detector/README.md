# Signature replay nonce check

## What it catches

This read-only check finds signature-authorized public functions where a recovered digest is not protected by a matching consumed nonce or one-time digest. It also reports partial guards such as mismatched nonce slots, no-op writes, reassigned digest keys, bypassable deadlines, and deadlines that are not signed.

## How to run

```sh
python3 checks/signature-replay-nonce-detector/check.py <path-to-solidity-folder>
```

JSON is the default. `--human` prints a compact report, `--json` selects JSON explicitly, and `--solc-version <version>` is retained for command compatibility. The check reads source and does not invoke a compiler.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Signature verification hidden in external contracts, assembly, or complex helper chains.
- Domain-separation mistakes that do not affect nonce or one-time digest consumption.
- Smart-account validation and cross-chain replay domains outside the scanned function.
- Compiler-backed confirmation. The self-test uses static source fixtures and does not compile them.

## Source

Source: [SWC-121, missing protection against signature replay attacks](https://swcregistry.io/docs/SWC-121/).
