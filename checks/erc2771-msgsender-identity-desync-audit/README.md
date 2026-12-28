# ERC-2771 Sender Identity Desync Audit

## What it catches

This check finds forwarder-aware contracts that use a contextual sender resolver such as `_msgSender()` for some actor logic but raw `msg.sender` for sibling account, authorization, event, refund, transfer, or callback logic. During a forwarded call, raw `msg.sender` is the trusted forwarder, so mixed resolution can split credit or authority between the logical user and the forwarder.

## How to run

```sh
python3 checks/erc2771-msgsender-identity-desync-audit/check.py <path-to-solidity-folder>
```

Use `--report <path>` to write the same JSON to exactly that path. Add `--enforce` to exit nonzero for findings or scan errors.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check targets standard ERC-2771 naming and structure. A custom forwarder that has no `ERC2771Context`, `_msgSender`, `_msgData`, `isTrustedForwarder`, or `trustedForwarder` signal falls outside its gate. The parser is best effort and does not compile Solidity or resolve behavior across files.

## Source

ERC-2771: https://eips.ethereum.org/EIPS/eip-2771.
