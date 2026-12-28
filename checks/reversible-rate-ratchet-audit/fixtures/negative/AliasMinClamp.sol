// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IMinAliasFeed { function read() external view returns (uint256); }

contract AliasMinClamp {
    IMinAliasFeed public feed;
    uint256 public boundary;
    uint256 public reward;

    function settle() external {
        uint256 oldBoundary = boundary;
        uint256 live = feed.read();
        boundary = live < oldBoundary ? live : oldBoundary;
        reward += oldBoundary - boundary;
    }
}
