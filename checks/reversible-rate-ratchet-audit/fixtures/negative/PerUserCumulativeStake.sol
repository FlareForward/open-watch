// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PerUserCumulativeStake {
    mapping(address => uint256) public deposited;
    mapping(address => uint256) public personalHigh;
    mapping(address => uint256) public points;

    function add(uint256 amount) external {
        deposited[msg.sender] += amount;
    }

    function settle(address user, uint256 oldAmount) external {
        uint256 current = deposited[user];
        personalHigh[user] = current > personalHigh[user] ? current : personalHigh[user];
        points[user] += (personalHigh[user] - oldAmount) * 2;
    }
}
