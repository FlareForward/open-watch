# EIP-7702 Delegation Audit

## What it catches

This check finds Solidity patterns made risky by delegated EOAs under EIP-7702. It covers four audit surfaces: insecure delegate contracts, chain ID zero authorization replay, ERC-4337 composition, and protocol-side EOA assumptions such as `tx.origin == msg.sender` or code-size gates.

### Review list

For delegate-intended contracts, review per-call authorization, nonce and deadline consumption, replay-domain binding, bounded target and value execution, ERC-7201 namespaced storage or an equivalent collision defense, and initializer protection. For ERC-4337 paths, bind validation to one exact operation and review callbacks into account code. For protocol contracts, replace caller-origin and code-size heuristics with explicit authorization and ordinary reentrancy defenses.

### Remediation list

Prefer reviewed account primitives. Bind signatures to `block.chainid`, nonce, deadline, delegate implementation, target, value, calldata hash, gas and payment terms, and operation type. Restrict execution targets to reviewed modules. Use namespaced storage for delegated account state and guard every initializer.

### Specification cross-check

The EIP-7702 specification defines authorization tuples, permits chain ID zero, writes delegation indicators as `0xef0100 || address`, and changes code-size behavior for delegated EOAs. Cross-check account code against those semantics and against the EIP-4337 validation rules it composes with.

## How to run

```sh
python3 checks/eip7702-delegation-audit/check.py <path-to-solidity-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check is lexical and does not prove authorization correctness, signature binding, storage safety, or exploitability. It skips dependency, build, artifact, and test folders. It does not replace a full Solidity audit or an ERC-4337 execution trace.

## Source

EIP-7702: https://eips.ethereum.org/EIPS/eip-7702. Cross-checks also use the OpenZeppelin Contracts documentation for `SignerEIP7702`, ERC-7821 execution, ERC-4337 utilities, and ERC-7201 storage namespaces.
