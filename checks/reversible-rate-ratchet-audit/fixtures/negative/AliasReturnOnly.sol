// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IReturnAliasFeed { function read() external view returns (uint256); }

contract AliasReturnOnly {
    IReturnAliasFeed public feed;
    uint256 public checkpoint;

    function settle() external returns (uint256) {
        uint256 oldCheckpoint = checkpoint;
        uint256 live = feed.read();
        if (live > oldCheckpoint) checkpoint = live;
        return checkpoint - oldCheckpoint;
    }
}
