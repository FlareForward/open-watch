// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AliasParameterGuard {
    uint256 public checkpoint;
    uint256 public units;
    uint256 public reward;

    function settle(uint256 supplied) external {
        uint256 oldCheckpoint = checkpoint;
        if (supplied > oldCheckpoint) checkpoint = supplied;
        reward += units * (checkpoint - oldCheckpoint) / 1e18;
    }
}
