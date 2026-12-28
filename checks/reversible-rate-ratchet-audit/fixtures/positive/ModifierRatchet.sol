// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IModifierProbe { function sample() external view returns (uint256); }

contract ModifierRatchet {
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    modifier accrue(IModifierProbe probe, address user) {
        uint256 oldValue = checkpoint;
        uint256 observed = probe.sample();
        if (observed > checkpoint) checkpoint = observed;
        _;
        credit[user] += (checkpoint - oldValue) * units[user] / 1e18;
    }

    function settle(IModifierProbe probe, address user) external accrue(probe, user) {}
}
