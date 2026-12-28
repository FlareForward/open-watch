// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IEmptySupplyAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract EmptySupplySweep {
    IEmptySupplyAsset public immutable asset;
    uint256 public totalSupply;

    constructor(IEmptySupplyAsset asset_) { asset = asset_; }

    function redeem(uint256 shares, address recipient) external {
        if (totalSupply == 0) {
            uint256 allAssets = asset.balanceOf(address(this));
            asset.transfer(recipient, allAssets);
            return;
        }
        asset.transfer(recipient, shares * asset.balanceOf(address(this)) / totalSupply);
    }
}
