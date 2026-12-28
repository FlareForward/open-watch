# Constant Read-Site Checked Semantics Audit

## What it catches

This check finds integer constants whose initializer overflows the declared type and whose value is read from both checked and `unchecked` code in one Solidity source file. That source shape can trigger the constant code-generation issue described in the Solidity 0.8.37 release notes.

## How to run

```sh
python3 checks/constant-read-site-checked-semantics-audit/check.py <solidity-file-or-folder>
```

Add `--human` for text output or `--enforce` to exit 1 when a high-severity finding or scan error is present.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This is not a Solidity compiler. It evaluates a limited set of constant integer expressions and uses lexical structure to classify read sites. Confirm the compiler version, IR pipeline, and surrounding code before treating a result as a compiler defect.

## Source

Source: [Solidity 0.8.37 release announcement](https://www.soliditylang.org/blog/2026/09/10/solidity-0.8.37-release-announcement/).
