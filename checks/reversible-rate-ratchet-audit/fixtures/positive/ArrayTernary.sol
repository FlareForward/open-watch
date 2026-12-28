// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IArrayProbe { function sample(uint256 key) external view returns (uint256); }

contract ArrayTernary {
    IArrayProbe public probe;
    uint256[] public checkpoints;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(uint256 key, address user, uint256 oldValue) external {
        uint256 observed = probe.sample(key);
        checkpoints[key] = observed > checkpoints[key] ? observed : checkpoints[key];
        credit[user] += (checkpoints[key] - oldValue) * units[user] / 1e18;
    }
}
