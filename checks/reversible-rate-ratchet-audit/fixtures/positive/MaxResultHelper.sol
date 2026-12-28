// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IMaxHelperFeed { function ratio() external view returns (uint256); }

contract MaxResultHelper {
    IMaxHelperFeed public feed;
    uint256 public stored = 1e18;
    uint256 public units;
    uint256 public reward;

    function larger(uint256 left, uint256 right) internal pure returns (uint256) {
        if (left > right) return left;
        return right;
    }

    function update() external {
        uint256 live = feed.ratio();
        uint256 selected = larger(stored, live);
        reward += (selected - stored) * units;
        stored = selected;
    }
}
