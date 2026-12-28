// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract CumulativeCounter {
    uint256 public emitted;
    uint256 public highest;
    mapping(address => uint256) public units;
    mapping(address => uint256) public rewards;

    function record(uint256 amount) external {
        emitted += amount;
    }

    function settle(address user, uint256 prior) external {
        uint256 current = emitted;
        highest = current > highest ? current : highest;
        rewards[user] += (highest - prior) * units[user];
    }
}
