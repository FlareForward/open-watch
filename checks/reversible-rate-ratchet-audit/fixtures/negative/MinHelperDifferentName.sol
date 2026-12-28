// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IMinimumProbeTwo { function sample() external view returns (uint256); }

contract MinHelperDifferentName {
    IMinimumProbeTwo public probe;
    uint256 public checkpoint = 2e18;
    uint256 public units;
    uint256 public credit;

    function choose(uint256 left, uint256 right) internal pure returns (uint256) {
        return left < right ? left : right;
    }

    function settle(uint256 oldValue) external {
        uint256 supplied = probe.sample();
        checkpoint = choose(supplied, checkpoint);
        credit += (oldValue - checkpoint) * units / 1e18;
    }
}
