// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ICrossSnapshotFeed { function value() external view returns (uint256); }

contract CrossFunctionStoredSnapshot {
    ICrossSnapshotFeed public feed;
    uint256 public checkpoint = 1e18;
    uint256 public previousCheckpoint;
    uint256 public reward;

    function observe() public {
        previousCheckpoint = checkpoint;
        uint256 live = feed.value();
        checkpoint = live > checkpoint ? live : checkpoint;
    }

    function accrue() public {
        reward += checkpoint - previousCheckpoint;
    }
}
