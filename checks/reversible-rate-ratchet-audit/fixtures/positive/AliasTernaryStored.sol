// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ITernaryAliasFeed { function value() external view returns (uint256); }

contract AliasTernaryStored {
    ITernaryAliasFeed public feed;
    uint256 public ceiling = 1e18;
    uint256 public stake;
    uint256 public reward;

    function settle() external {
        uint256 oldCeiling = ceiling;
        uint256 candidate = feed.value();
        ceiling = candidate > oldCeiling ? candidate : oldCeiling;
        reward += stake * (ceiling - oldCeiling) / oldCeiling;
    }
}
