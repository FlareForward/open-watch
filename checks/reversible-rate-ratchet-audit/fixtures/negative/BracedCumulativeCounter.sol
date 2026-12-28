// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract BracedCumulativeCounter {
    uint256 public total;
    uint256 public high;
    mapping(address => uint256) public weight;
    mapping(address => uint256) public points;

    function append(uint256 amount) external {
        total += amount;
    }

    function settle(address user) external {
        uint256 r = total;
        if (r > high) {
            points[user] += (r - high) * weight[user];
            high = r;
        }
    }
}
