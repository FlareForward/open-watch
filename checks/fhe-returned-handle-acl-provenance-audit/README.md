# Returned encrypted handle access check

## What it catches

This read-only check finds an encrypted handle returned by an external Solidity call and then used in the same function before a recognized access check names that same identifier. It covers handles returned by `confidentialBalanceOf` and callback results returned by `onConfidentialTransferReceived`, with configurable producer and access-check names.

## How to run

```sh
python3 checks/fhe-returned-handle-acl-provenance-audit/check.py <path-to-solidity-folder>
```

JSON is the default. Use `--human` for the text report; `--json` remains accepted as a no-op. Use `--enforce` to exit `1` on a high finding. Use `--producers` and `--acl-markers` to replace the recognized call-name lists.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This is an identifier-binding heuristic, not compiler dataflow. It does not resolve aliases, inheritance, cross-function or cross-contract flow, library-delegated checks under unknown names, or access checks in modifiers. A finding proves only that the same identifier appears at a later use before a configured access-check call in the same function. It does not prove exploitability.

The self-test uses source fixtures only and needs no compiler or network. The fixtures use `keeper` as the callback parameter's role name.

## Source

Source: [GHSA-29h2-jr22-frmh](https://github.com/advisories/GHSA-29h2-jr22-frmh).
