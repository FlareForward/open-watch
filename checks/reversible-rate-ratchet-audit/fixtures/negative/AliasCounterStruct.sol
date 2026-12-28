// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AliasCounterStruct {
    struct State { uint256 cumulative; uint256 checkpoint; uint256 reward; }
    State internal state;

    function add(uint256 amount) external { state.cumulative += amount; }

    function settle() external {
        uint256 oldCheckpoint = state.checkpoint;
        uint256 nextCounter = state.cumulative;
        if (nextCounter > oldCheckpoint) state.checkpoint = nextCounter;
        state.reward += state.checkpoint - oldCheckpoint;
    }
}
