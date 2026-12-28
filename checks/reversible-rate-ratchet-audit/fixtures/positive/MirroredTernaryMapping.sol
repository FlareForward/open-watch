// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IMappingProbe { function sample(bytes32 key) external view returns (uint256); }

contract MirroredTernaryMapping {
    IMappingProbe public probe;
    mapping(bytes32 => uint256) public checkpoints;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(bytes32 key, address user, uint256 oldValue) external {
        uint256 observed = probe.sample(key);
        checkpoints[key] = checkpoints[key] <= observed ? observed : checkpoints[key];
        credit[user] += (checkpoints[key] - oldValue) * units[user] / 1e18;
    }
}
