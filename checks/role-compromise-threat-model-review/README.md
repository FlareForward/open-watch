# Role Compromise Threat Model Review

## What it catches

This check inventories state-changing public and external functions by privilege gate. It recognizes role modifiers, custom `only...` modifiers, direct caller guards, and functions with no visible gate, then produces either Open Watch JSON or a Markdown worksheet for manual threat-model answers.

## How to run

```sh
python3 checks/role-compromise-threat-model-review/check.py <solidity-file-or-folder>
```

Add `--markdown` to print the worksheet. Add `--out <path>` to write the worksheet to exactly that path.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The scanner is a single-file lexical pass. It can miss privileges reached through delegated calls, proxy administration, cross-contract trust, upgrade paths, or off-chain systems. `PERMISSIONLESS` means no recognized gate was found in the same file, not that the function is unsafe.

## Source

Source: [OpenZeppelin access-control documentation](https://docs.openzeppelin.com/contracts/5.x/access-control).
