# Approval-Holder Arbitrary Call Audit

## What it catches

This check finds contracts that can spend user-approved tokens and also make a low-level call whose target or calldata is controlled by the caller. It follows several local taint shapes and clears a candidate only when a dominating target fixed to a constant or immutable, sufficient selector restriction, or complete token-target exclusion is visible, or when the target is on a list and either the contract writes the call data itself or the selector is on a positive selector list. An approved-target list does not clear caller-written call data on its own, because the list proves only which contract is called, and a listed token would let any caller spend the approvals users gave.

## How to run

```sh
python3 checks/approval-holder-arbitrary-call-audit/check.py <solidity-file-or-folder>
```

Add `--human` for readable findings or `--enforce` to exit 1 for a high-severity finding or scan error.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

### Known gaps

This is a first-pass lexical screen, not a proof. A clean result means no covered pattern matched, never that the contract is safe. The check does not read what is on an approved-target list, so it reports every list over caller-written call data and a person has to read the entries. A target compared with `==` to a plain `address constant` is treated as pinned even when that constant is a token, and a selector list is not read either. The assembly and Solidity paths can disagree on a fixed non-drain selector, and assembly taint is partly line-based, so formatting can change a result. A fixed-size buffer filled element by element in Solidity and then sent from assembly can report clean.

Drainable shapes that can report clean include tokens stored in struct members, mappings, or arrays; qualified helper calls; named-argument calls; internal function pointers; lowercase struct types; string calldata; memory-reference reassignment; additional token drain selectors; several uncommon spender-evidence forms; qualified delegated-call helpers; six-argument assembly delegated calls; and target or calldata values staged in storage. Caller-writable allowlists reached through indirect or cross-contract paths can also look valid.

Selector restrictions cover the selector families the detector knows. They can miss ERC-4626 owner-argument withdrawals, other token movement methods, batch transfer variants, and custom token interface names. Access control does not clear a finding because a privileged generic executor on an approved contract still deserves review.

Safe shapes that can be reported include self-delegating multicalls, guards placed after a call, per-target selector allowlists, a target fixed to the current contract, target lists that hold only contracts which cannot move user tokens, an assembly call whose buffer holds a fixed safe selector with caller-written arguments, guards inside `unchecked`, and some `try`/`catch` guards. Files below `lib`, `node_modules`, `out`, or `cache` relative to the scan root are skipped.

## Source

Source: [BlockSec's January 2026 incident review](https://blocksec.com/blog/newsletter-january-2026).
