// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRecipientAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract RecipientBalanceTransfer {
    IRecipientAsset public immutable asset;
    uint256 public liquidity;

    constructor(IRecipientAsset asset_) { asset = asset_; }

    function matchBalance(uint256 amount, address recipient) external {
        if (liquidity == 0) {
            asset.transfer(recipient, asset.balanceOf(recipient));
            return;
        }
        asset.transfer(recipient, amount);
    }
}
