// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ITransferRateFeed { function value() external view returns (uint256); }
interface ITransferToken { function transfer(address to, uint256 amount) external returns (bool); }

contract AliasTransferSink {
    ITransferRateFeed public feed;
    ITransferToken public token;
    uint256 public checkpoint = 1e18;
    uint256 public units;

    function settle(address user) external {
        uint256 oldCheckpoint = checkpoint;
        uint256 live = feed.value();
        if (live > oldCheckpoint) checkpoint = live;
        token.transfer(user, units * (live - oldCheckpoint) / 1e18);
    }
}
