// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AliasCounterScalar {
    uint256 public cumulative;
    uint256 public checkpoint;
    uint256 public reward;

    function add(uint256 amount) external { cumulative += amount; }

    function settle() external {
        uint256 oldCheckpoint = checkpoint;
        uint256 nextCounter = cumulative;
        if (nextCounter > oldCheckpoint) checkpoint = nextCounter;
        reward += checkpoint - oldCheckpoint;
    }
}
