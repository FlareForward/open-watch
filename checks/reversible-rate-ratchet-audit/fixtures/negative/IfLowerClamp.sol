// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ILowerProbe { function sample() external view returns (uint256); }

contract IfLowerClamp {
    ILowerProbe public probe;
    uint256 public floor = type(uint256).max;
    uint256 public units;
    uint256 public credit;

    function settle(uint256 oldValue) external {
        uint256 supplied = probe.sample();
        if (supplied < floor) floor = supplied;
        credit += (oldValue - floor) * units / 1e18;
    }
}
