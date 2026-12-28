// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRedeemAsset {
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract StandardRedeem {
    IRedeemAsset public immutable asset;
    uint256 public totalAssets;
    uint256 public totalSupply;

    constructor(IRedeemAsset asset_) { asset = asset_; }

    function convertToAssets(uint256 shares) public view returns (uint256) {
        return shares * totalAssets / totalSupply;
    }

    function redeem(uint256 shares, address recipient) external {
        asset.transfer(recipient, convertToAssets(shares));
    }
}
