// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IHealthyAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract FullBalanceHealthyBranch {
    IHealthyAsset public immutable asset;
    uint256 public liquidity;

    constructor(IHealthyAsset asset_) { asset = asset_; }

    function withdraw(uint256 amount, address recipient) external {
        if (liquidity == 0) {
            asset.transfer(recipient, amount);
        } else {
            asset.transfer(recipient, asset.balanceOf(address(this)));
        }
    }
}
