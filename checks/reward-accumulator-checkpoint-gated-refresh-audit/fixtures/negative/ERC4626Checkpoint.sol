// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic ERC-4626-style control; not upstream or victim source.
contract ERC4626Checkpoint {
    uint256 public assetBalance;
    uint256 public lastTotalAssets;
    uint256 public accumulatedYield;

    function totalAssets() public view returns (uint256) { return assetBalance; }

    function harvest() external {
        uint256 live = totalAssets();
        accumulatedYield += live - lastTotalAssets;
        lastTotalAssets = live;
    }
}
