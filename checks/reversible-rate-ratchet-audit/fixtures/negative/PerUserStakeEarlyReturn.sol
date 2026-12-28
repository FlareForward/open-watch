// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PerUserStakeEarlyReturn {
    mapping(address => uint256) public deposited;
    mapping(address => uint256) public peak;
    mapping(address => uint256) public points;

    function deposit(address user, uint256 amount) external {
        deposited[user] += amount;
    }

    function settle(address user, uint256 old) external {
        uint256 r = deposited[user];
        if (r <= peak[user]) return;
        peak[user] = r;
        points[user] += (peak[user] - old) * 2;
    }
}
