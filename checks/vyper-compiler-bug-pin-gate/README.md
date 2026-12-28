# Vyper Compiler Bug Pin Gate

## What it catches

This check resolves exact Vyper compiler pins from common project files and source directives, then compares every pin with a dated, normalized security-advisory snapshot. Pin matches create findings; shallow source greps add triage context for a limited set of advisories but never suppress a pin finding.

## How to run

```sh
python3 checks/vyper-compiler-bug-pin-gate/check.py <repository-folder>
```

Use `--human` for text, `--json` to select JSON explicitly, or `--enforce` to exit 1 unless the result is `NOT_AFFECTED_BY_SNAPSHOT`.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check does not execute configuration, resolve packages, compile contracts, compare bytecode, or prove a compiler defect is reachable. Range-only declarations are not exact pins. Construct checks are deliberately shallow. The raw advisory response is not committed. `scripts/refresh_snapshot.py --fetch <raw-path>` uses the network and is never run by the self-test; review raw and normalized changes before accepting a refresh.

## Source

Source: [Vyper security advisories](https://github.com/vyperlang/vyper/security/advisories).
