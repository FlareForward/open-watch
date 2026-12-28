# Bridge proof completeness check

## What it catches

This read-only check finds cross-chain message, withdrawal, claim, and attestation paths where a proof can be absent, optional, ignored, checked against an untrusted root, incompletely bound to its message domain, replayed, or consumed after an unsafe external call. It also flags decoded attestation data used before a recognized verification gate.

## How to run

```sh
python3 checks/bridge-proof-completeness-audit/check.py <path-to-solidity-folder>
```

JSON is the default. Use `--human` for the text report; `--json` remains accepted as a no-op. Use `--sol-dir <path>` as an alternative to the positional path. Use `--min-severity low|medium|high|critical` to filter findings.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This is a source heuristic, not a proof verifier. It does not establish that a root is genuinely authenticated, that a decoded structure has the intended meaning, or that every field required by an application is bound. It can miss verification hidden in helpers and can report harmless functions whose names and nearby calls resemble proof consumers. Manual review must trace the sink, root source, preimage, replay state, and verification result.

The JSON pattern file is loaded relative to `check.py`, so the check works from any current directory.

## Source

Source: [the included incident note](references/taiko-2026-06-22-postmortem.md) and the [public incident postmortem](https://www.paragraph.com/@taiko-labs/taiko-security-incident-a-postmortem-and-next-steps).
