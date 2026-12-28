// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ICrossProbe { function sample() external view returns (uint256); }

contract CrossFunctionPayout {
    ICrossProbe public probe;
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function update() public {
        uint256 observed = probe.sample();
        checkpoint = observed > checkpoint ? observed : checkpoint;
    }

    function settle(address user, uint256 oldValue) external {
        uint256 delta = checkpoint - oldValue;
        credit[user] += delta * units[user] / 1e18;
    }
}
