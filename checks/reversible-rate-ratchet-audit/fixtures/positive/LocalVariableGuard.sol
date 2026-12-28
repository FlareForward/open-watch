// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ILocalProbe { function sample() external view returns (uint256); }

contract LocalVariableGuard {
    ILocalProbe public probe;
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(address user) external {
        uint256 oldValue = checkpoint;
        uint256 working = checkpoint;
        uint256 observed = probe.sample();
        if (observed > working) working = observed;
        checkpoint = working;
        credit[user] += (checkpoint - oldValue) * units[user] / 1e18;
    }
}
