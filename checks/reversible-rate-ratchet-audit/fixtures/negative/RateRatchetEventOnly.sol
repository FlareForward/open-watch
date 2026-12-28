// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IEventProbeTwo { function sample() external view returns (uint256); }

contract RateRatchetEventOnly {
    IEventProbeTwo public probe;
    uint256 public checkpoint;
    event Changed(uint256 delta);

    function observe() external {
        uint256 oldValue = checkpoint;
        uint256 supplied = probe.sample();
        checkpoint = supplied > checkpoint ? supplied : checkpoint;
        emit Changed(checkpoint - oldValue);
    }
}
