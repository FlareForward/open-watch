// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IMappingAliasFeed { function quote(address asset) external view returns (uint256); }

contract AliasMappingSlot {
    IMappingAliasFeed public feed;
    mapping(address => uint256) public marks;
    mapping(address => uint256) public deposits;
    mapping(address => uint256) public credit;

    function settle(address asset, address user) external {
        uint256 prior = marks[asset];
        uint256 measured = feed.quote(asset);
        if (measured >= prior) {
            marks[asset] = measured;
        }
        credit[user] += deposits[user] * (marks[asset] - prior) / 1e18;
    }
}
