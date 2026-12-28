// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ILocalMapProbe { function sample(uint256 key) external view returns (uint256); }

contract LocalMappingGuard {
    ILocalMapProbe public probe;
    mapping(uint256 => uint256) public checkpoints;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(uint256 key, address user) external {
        uint256 oldValue = checkpoints[key];
        uint256 working = checkpoints[key];
        uint256 observed = probe.sample(key);
        if (working < observed) { working = observed; }
        checkpoints[key] = working;
        credit[user] += (checkpoints[key] - oldValue) * units[user] / 1e18;
    }
}
