// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAliasScalarFeed { function read() external view returns (uint256); }

contract AliasSnapshotScalar {
    IAliasScalarFeed public feed;
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public balance;
    mapping(address => uint256) public accrued;

    function settle(address user) external {
        uint256 beforeValue = checkpoint;
        uint256 observed = feed.read();
        if (observed > beforeValue) {
            checkpoint = observed;
        }
        accrued[user] += balance[user] * (checkpoint - beforeValue) / 1e18;
    }
}
