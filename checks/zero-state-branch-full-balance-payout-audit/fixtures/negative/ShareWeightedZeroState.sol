// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IWeightedAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract ShareWeightedZeroState {
    IWeightedAsset public immutable asset;
    uint256 public liquidity;
    uint256 public totalShares;

    constructor(IWeightedAsset asset_) { asset = asset_; }

    function withdraw(uint256 shareAmount, address recipient) external {
        if (liquidity == 0) {
            uint256 payout = asset.balanceOf(address(this)) * shareAmount / totalShares;
            asset.transfer(recipient, payout);
            return;
        }
        asset.transfer(recipient, shareAmount);
    }
}
