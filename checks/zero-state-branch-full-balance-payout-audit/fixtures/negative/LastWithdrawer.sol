// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ILastAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract LastWithdrawer {
    ILastAsset public immutable asset;
    uint256 public totalShares;

    constructor(ILastAsset asset_) { asset = asset_; }

    function withdraw(uint256 shareAmount, address recipient) external {
        if (totalShares == shareAmount) {
            asset.transfer(recipient, asset.balanceOf(address(this)));
            return;
        }
        uint256 payout = asset.balanceOf(address(this)) * shareAmount / totalShares;
        asset.transfer(recipient, payout);
    }
}
