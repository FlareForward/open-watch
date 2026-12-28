// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IUnrelatedAliasFeed { function read() external view returns (uint256); }

contract AliasRateUnrelatedDelta {
    IUnrelatedAliasFeed public feed;
    uint256 public checkpoint;
    uint256 public otherBefore;
    uint256 public otherAfter;
    uint256 public reward;

    function settle() external {
        uint256 oldCheckpoint = checkpoint;
        uint256 live = feed.read();
        if (live > oldCheckpoint) checkpoint = live;
        reward += otherAfter - otherBefore;
    }
}
