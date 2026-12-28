// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IDifferentSlotFeed { function read(address asset) external view returns (uint256); }

contract AliasDifferentMappingSlot {
    IDifferentSlotFeed public feed;
    mapping(address => uint256) public checkpoint;
    uint256 public reward;

    function settle(address asset, address other) external {
        uint256 oldCheckpoint = checkpoint[asset];
        uint256 live = feed.read(asset);
        if (live > oldCheckpoint) checkpoint[asset] = live;
        reward += (checkpoint[other] - oldCheckpoint) * 2;
    }
}
