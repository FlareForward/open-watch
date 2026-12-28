// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IResetAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract PublicResetThenSweep {
    IResetAsset public immutable asset;
    uint256 public liquidity;

    constructor(IResetAsset asset_) { asset = asset_; }

    function resetLiquidity() external {
        liquidity = 0;
    }

    function withdraw(uint256 shares, address recipient) external {
        if (liquidity == 0) {
            asset.transfer(recipient, asset.balanceOf(address(this)));
            return;
        }
        asset.transfer(recipient, shares);
    }
}
