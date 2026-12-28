// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract OstiumStylePositive {
    struct PriceReport {
        bytes32 market;
        int256 price;
        uint256 timestamp;
        bytes signature;
    }

    struct Position {
        int256 entryPrice;
        uint256 size;
        int256 realizedPnl;
    }

    uint256 public maxAge = 30;
    mapping(bytes32 => mapping(address => Position)) public positions;

    function settle(bytes32 market, PriceReport calldata report) external {
        require(_verify(report), "bad signer");
        require(block.timestamp - report.timestamp <= maxAge, "stale");

        Position storage position = positions[market][msg.sender];
        int256 pnl = (report.price - position.entryPrice) * int256(position.size);
        position.realizedPnl += pnl;
    }

    function _verify(PriceReport calldata) internal pure returns (bool) {
        return true;
    }
}
