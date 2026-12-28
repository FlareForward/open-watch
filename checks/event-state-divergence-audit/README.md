# Event-State Divergence Audit

## What it catches

This check finds local Solidity state changes with missing events, events emitted on only some state-writing branches, event arguments that do not match the written value, and events emitted before the state write they describe.

## How to run

```sh
python3 checks/event-state-divergence-audit/check.py <path-to-solidity-folder>
```

JSON is the default. `--json` is accepted as a no-op, `--human` prints the text report, and `--enforce` exits 1 on high findings or error statuses.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The reader is local to each source file. It does not infer a project-wide event specification, compare topic hashes across a corpus, analyze cross-contract emitter authority, or prove how an off-chain consumer interprets a log.

## Source

Source: [EventSpec: Defining and Detecting Event-Semantic Issues in Blockchain Ecosystems](https://arxiv.org/abs/2609.07865).
