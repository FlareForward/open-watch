// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPlainProbeTwo { function sample() external view returns (uint256); }

contract ExternalPlainWritePayout {
    IPlainProbeTwo public probe;
    uint256 public checkpoint;
    uint256 public units;
    uint256 public credit;

    function settle(uint256 oldValue) external {
        checkpoint = probe.sample();
        credit += (checkpoint - oldValue) * units;
    }
}
