# Environment fallback check

## What it catches

This read-only check scans Foundry scripts and tests for `vm.envOr(...)` defaults that can hide missing, empty, or malformed configuration. It separates sensitive address defaults, sensitive numeric defaults, test gates that silently return or skip, and lower-risk defaults such as gas limits, labels, URLs, salts, and verbosity. Version context records whether malformed values fall back before Foundry 1.8.5 or revert from 1.8.5 onward.

## How to run

```sh
python3 checks/envor-silent-fallback-audit/check.py <path-to-solidity-folder> --forge-version 1.8.5
```

Omit `--forge-version` to read the local `forge --version`. Use `--enforce` to exit `1` when a `HIGH` finding is present. Use `--output <path>` to write the JSON report to that exact path, creating parent folders.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This check does not prove that an environment value is supplied in deployment, that a default address is controlled safely, or that a test gate is inappropriate. String overloads and array overloads have different empty-value behavior, which is recorded rather than treated as a scalar default.

The output path may be anywhere except inside the scanned root. The self-test checks that an output inside the scanned root is rejected.

## Source

Source: [Foundry 1.8.5 release notes](https://github.com/foundry-rs/foundry/releases/tag/v1.8.5) and [the envOr parse-error fix](https://github.com/foundry-rs/foundry/pull/16924).
