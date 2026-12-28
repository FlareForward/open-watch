// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IEarlyObservation {
    function value() external view returns (uint256);
}

contract EarlyReturnConstructor {
    IEarlyObservation public feed;
    uint256 public high;
    mapping(address => uint256) public balance;
    mapping(address => uint256) public reward;

    constructor() {
        high = 1e18;
    }

    function checkpoint(address user) external {
        uint256 old = high;
        uint256 r = feed.value();
        if (r <= high) return;
        high = r;
        reward[user] += (high - old) * balance[user] / 1e18;
    }
}
