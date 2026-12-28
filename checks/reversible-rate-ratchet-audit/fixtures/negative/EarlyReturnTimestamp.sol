// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract EarlyReturnTimestamp {
    uint256 public latest;
    mapping(address => uint256) public weight;
    mapping(address => uint256) public credit;

    function settle(address user, uint256 old) external {
        uint256 r = block.timestamp;
        if (r <= latest) return;
        latest = r;
        credit[user] += (latest - old) * weight[user];
    }
}
