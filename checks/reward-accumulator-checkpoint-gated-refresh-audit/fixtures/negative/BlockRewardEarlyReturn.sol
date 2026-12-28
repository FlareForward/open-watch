// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic block-reward control; not upstream or victim source.
contract BlockRewardEarlyReturn {
    uint256 public blockBalance;
    uint256 public lastRewardBlock;
    uint256 public accRewardPerShare;

    function updatePool() external {
        if (block.number <= lastRewardBlock) return;
        uint256 live = blockBalance;
        accRewardPerShare += live - lastRewardBlock;
        lastRewardBlock = block.number;
    }
}
