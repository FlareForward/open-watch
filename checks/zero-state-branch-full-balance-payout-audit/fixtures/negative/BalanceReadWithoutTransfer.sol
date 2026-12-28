// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IReadAsset {
    function balanceOf(address account) external view returns (uint256);
}

contract BalanceReadWithoutTransfer {
    IReadAsset public immutable asset;
    uint256 public liquidity;

    constructor(IReadAsset asset_) { asset = asset_; }

    function preview(uint256 shares) external view returns (uint256) {
        if (liquidity == 0) {
            return asset.balanceOf(address(this));
        }
        return shares;
    }
}
