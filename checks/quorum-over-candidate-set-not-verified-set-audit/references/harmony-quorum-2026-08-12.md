# Harmony Quorum Anchor

Anchor: Harmony `consensus/quorum/verifier.go` `IsQuorumAchievedByMask()`, 2026-08-12, patched in PR #5101.

Verbatim buggy snippet:

```go
got := int64(len(mask.Publics)); exp := uv.thresholdKeyCount(); return got > exp
```

Two sentences from the sigintzero write-up linked below describe the fault:

> "That expression weighs committee size against the threshold, which has nothing to do with the bitmap, and returns the same answer whether every validator signed or none did."

> "An empty BLS aggregate is the identity element, and it verifies against an empty key set"

URLs:

- https://sigintzero.com/blog/harmony-4b-one-cross-shard-receipt-replay
- https://blog.verichains.io/p/harmony-cross-shard-receipt-replay
