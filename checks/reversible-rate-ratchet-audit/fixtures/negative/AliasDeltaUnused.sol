// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IUnusedAliasFeed { function read() external view returns (uint256); }

contract AliasDeltaUnused {
    IUnusedAliasFeed public feed;
    uint256 public checkpoint;
    event Observed(uint256 amount);

    function observe() external {
        uint256 oldCheckpoint = checkpoint;
        uint256 live = feed.read();
        checkpoint = live > oldCheckpoint ? live : oldCheckpoint;
        uint256 delta = live - oldCheckpoint;
        emit Observed(delta);
    }
}
