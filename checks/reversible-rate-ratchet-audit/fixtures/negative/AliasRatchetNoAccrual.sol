// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface INoAccrualAliasFeed { function read() external view returns (uint256); }

contract AliasRatchetNoAccrual {
    INoAccrualAliasFeed public feed;
    uint256 public checkpoint;

    function observe() external {
        uint256 oldCheckpoint = checkpoint;
        uint256 live = feed.read();
        if (live > oldCheckpoint) checkpoint = live;
    }
}
