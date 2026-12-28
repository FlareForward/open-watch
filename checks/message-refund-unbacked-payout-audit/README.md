# Message Refund Unbacked Payout Audit

## What it catches

This check reads functions that receive a cross-chain message, and the helpers they call, and looks for a payout of the contract's own funds that rests only on what the message says. The receiving functions are `lzCompose`, `lzReceive`, `_lzReceive`, `_nonblockingLzReceive`, `ccipReceive`, `_ccipReceive`, `receiveWormholeMessages`, `handle(uint32,bytes32,bytes)`, `onOFTReceived`, `xReceive`, `executeWithToken`, `_executeWithToken` and `sgReceive`.

A check that the bridge endpoint or router called the function is not enough. It shows who delivered the message, not who sent it or that tokens came with it.

- `MRU-001`: tokens whose address and amount both come from the message, or native currency whose amount does, are sent out.
- `MRU-002`: the token is fixed or stored, but the amount comes from the message.

Any one of these clears a finding when it has to hold for the payout to run:

1. The sending app or sender is compared with a stored value, a constant, a stored mapping or a registry. Comparing it with another value from the same message does not count, and neither does a call that takes message values and hands one back. A yes or no helper in the contract is judged by what its body checks, not by its name.
2. For `MRU-001`, the token is limited to a stored value or list. The payout then drops to `MRU-002` unless the sender is also checked.
3. The amount is bounded by a measured change in the contract's balance, or by a record mapping that the handler, or a function it calls, fills from a measured or delivered amount.

In `sgReceive` and `onOFTReceived`, a check of `msg.sender` against a stored value vouches only for the token and amount the router or token delivered. Anything read from the payload is still the sender's claim.

When a contract builds on a LayerZero receiving base that is not among the scanned files, the internal hook (`_lzReceive` or `_nonblockingLzReceive`) is treated as already checking the sender, because the base does so before it calls the hook.

## How to run

```sh
python3 checks/message-refund-unbacked-payout-audit/check.py <solidity-file-or-folder>
```

Add `--human` for readable findings or `--enforce` to exit 1 for a finding or scan error.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

### Known gaps

This is a first-pass lexical screen, not a proof. A clean result means no covered pattern matched, never that the contract is safe.

- A stored check that the owner, or anyone, can set to any value still counts as a check. Read who can write it.
- Bridge-delivered values (CCIP `destTokenAmounts`, the Axelar symbol and amount, the Connext amount and asset) are trusted on the assumption that the router or gateway caller check exists. The check does not confirm it.
- In `lzCompose`, a sender check against a trusted OFT clears a payout whose token and amount are decoded from the payload, although the OFT only vouches for the amount it delivered.
- Any one binding clears a finding. A sender check does not show that the trusted sender sends honest amounts, a sender parameter check does not show that the caller was checked, and a balance or record proof is not checked for reuse.
- A value copied into a state variable is followed only within the function that copies it. One saved by a message and paid out by another function is missed.
- Token movements written as low-level calls are followed for `transfer` and `transferFrom` call data built in place with `abi.encodeWithSelector`, `abi.encodeCall` or `abi.encodeWithSignature`. Call data built elsewhere, or for another token method, is missed.
- Helpers are followed by name and number of arguments, a few calls deep. Calls through another contract, `using for` methods, function pointers and overloads with the same number of arguments are not followed.
- Inline assembly is not read, so payouts and checks written in assembly are missed.
- Only the listed receiving function names are read. Token approvals, mints and calls to outside routers that send no native currency are not payouts here.
- A library base named like an `OApp`, `OFT`, `ONFT` or `NonblockingLzApp` receiver is trusted by name to check the sender. An undefined helper or a call on a stored registry is also judged by its name.
- A contract that another scanned contract builds on is read only through the contracts that build on it.
- Some safe code is reported, including a sender or record getter that is called with a message value (such as a peer lookup by chain number), a record filled by a different function such as a deposit, a payout of the delivered amount in a token the handler compared with the delivered token, checks inside a modifier or helper that is not among the scanned files, an amount reduced to a measured balance with an `if`, signature or proof verification of the message, and admin-only receiving functions.
- Files below `lib`, `node_modules`, `out`, or `cache` relative to the scan root are skipped.

## Source

Written from a reviewed drain on a public network in December 2026.
