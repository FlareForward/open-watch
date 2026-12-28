// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAliasInsideFeed { function quote() external view returns (uint256); }

contract AliasNewValueInside {
    IAliasInsideFeed public feed;
    uint256 public watermark = 1e18;
    uint256 public units;
    uint256 public earned;

    function update() external {
        uint256 previous = watermark;
        uint256 nextValue = feed.quote();
        if (nextValue >= previous) {
            watermark = nextValue;
            earned += units * (nextValue - previous) / 1e18;
        }
    }
}
