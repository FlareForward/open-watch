# Aztec Legacy RollupProcessor Escape Hatch Drain

- Date: 2026-06-17
- Estimated impact: about $2.16M drained from Aztec's legacy immutable RollupProcessor bridge path.
- Source: https://www.darknavy.org/web3/exploits/aztec-private-rollup-bridge-escape-hatch-claim-proof-drain/

## Summary

The vulnerable path confused proof acceptance with custody authorization. The escape hatch accepted attacker-supplied proof data and forwarded it into `processDepositsAndWithdrawals`. The verifier accepted a degenerate/legacy `rollupSize == 0` path, so proof success did not guarantee that the withdrawal recipient was an authorized depositor or claim owner.

The dangerous bridge-layer pattern was:

```solidity
outputOwner := mload(add(proofDataPtr, 0x160))
withdraw(publicOutput, outputOwner, assetId)
```

The contract read `outputOwner` directly from proof data and used it as the withdrawal recipient without cross-referencing a stored deposit, pending claim, provider authorization, or owner binding.

## Audit Lesson

A proof can establish statement validity, but custody release must still bind the recipient to stored bridge state. For value sinks, the question is not just "did the proof verify?" It is "who is allowed to receive this value, and where did that authorization come from?"

## Same-Week Class Confirmation

A separate forged-proof incident reported on 2026-06-21 confirms this as a broader class: proof acceptance or proof forgery can become fund loss when contracts let proof-controlled data choose the value recipient.
