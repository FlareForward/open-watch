// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IDeltaProbe { function sample() external view returns (uint256); }

contract DeltaUnrelatedToRatchet {
    IDeltaProbe public probe;
    uint256 public checkpoint;
    uint256 public otherValue;
    uint256 public units;
    uint256 public credit;

    function settle(uint256 oldValue) external {
        uint256 supplied = probe.sample();
        checkpoint = supplied > checkpoint ? supplied : checkpoint;
        credit += (otherValue - oldValue) * units;
    }
}
