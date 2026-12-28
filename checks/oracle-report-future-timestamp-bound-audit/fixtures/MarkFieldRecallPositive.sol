// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Regression fixture: a bare perp price field named `mark` (not `markPrice`) must be
// recognized. This was a FALSE NEGATIVE (0 findings) before PRICE_FIELD_RE was broadened
// to include the bare `mark`/`spot` forms. Floor-only staleness check, leveraged
// settlement context -> expected HIGH, missing upper-bound + monotonic.
contract PerpMarkRecall {
    struct MarkReport {
        bytes32 market;
        uint256 mark;
        uint64 publishTime;
        bytes signature;
    }

    mapping(bytes32 => int256) public positionPnl;

    function settlePosition(bytes32 market, MarkReport calldata report) external {
        require(block.timestamp - report.publishTime <= 45, "stale");
        positionPnl[market] += int256(report.mark);
    }
}
