# Caller-Attested Authorization Audit

## What it catches

This check finds privileged Solidity entry points that ask `msg.sender` to attest to its own legitimacy, such as a caller reporting that a module is enabled or that it came from an expected factory. It also reports caller-controlled low-level calls reached from that weak gate when the surrounding contract holds standing privilege. A safe design independently binds the caller through stored state, a registry, a factory-derived address, or a CREATE2 derivation.

## How to run

```sh
python3 checks/caller-attested-authorization-audit/check.py <path-to-solidity-folder>
```

Add `--human` for readable text. Add `--enforce` to exit nonzero for high findings or scan errors.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The parser is lexical and does not compile Solidity or prove exploitability. It follows direct calls and one reachable helper shape, but it does not model arbitrary inheritance, assembly control flow, or cross-contract data flow. Review each finding and confirm whether an independent caller binding exists outside the recognized shapes.

## Source

This rule is an original structural check; no single public write-up is its source.
