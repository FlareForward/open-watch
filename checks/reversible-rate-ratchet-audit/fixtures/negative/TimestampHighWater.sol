// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract TimestampHighWater {
    uint256 public latest;
    mapping(address => uint256) public weight;
    mapping(address => uint256) public credit;

    function settle(address user, uint256 oldTime) external {
        uint256 current = block.timestamp;
        if (current > latest) latest = current;
        credit[user] += (latest - oldTime) * weight[user];
    }
}
