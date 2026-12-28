// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract GeneralizationPublishTimePositive {
    struct QuoteEnvelope {
        bytes32 symbol;
        uint256 mid;
        uint64 publishTime;
        bytes witness;
    }

    uint256 public heartbeat = 60;
    mapping(bytes32 => uint256) public latestSpot;

    function pushSpot(QuoteEnvelope calldata quote) external {
        uint64 observedAt = quote.publishTime;
        require(block.timestamp - observedAt < heartbeat, "old quote");

        uint256 scaledQuote = quote.mid * 1e10;
        latestSpot[quote.symbol] = scaledQuote;
    }
}
