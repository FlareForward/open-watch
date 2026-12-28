// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract UnusedTimeFieldNegative {
    struct SignedReport {
        bytes32 market;
        uint256 timestamp;
        uint256 price;
    }

    mapping(bytes32 => uint256) public lastSeen;
    uint256 public unrelatedValue;

    event Seen(bytes32 indexed market, uint256 timestamp);

    function cacheTimestampOnly(SignedReport calldata report) external {
        lastSeen[report.market] = report.timestamp;
        emit Seen(report.market, report.timestamp);
    }

    function unrelatedPricing(uint256 price) external {
        unrelatedValue = price * 2;
    }
}
