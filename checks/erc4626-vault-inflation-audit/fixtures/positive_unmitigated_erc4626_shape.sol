// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface PlainVaultAsset {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract PlainUnmitigatedVault {
    PlainVaultAsset public immutable asset;
    mapping(address => uint256) private balances;
    uint256 private outstanding;

    constructor(PlainVaultAsset asset_) {
        asset = asset_;
    }

    function deposit(uint256 assetAmount, address beneficiary) external returns (uint256 mintedShares) {
        mintedShares = previewDeposit(assetAmount);
        asset.transferFrom(msg.sender, address(this), assetAmount);
        balances[beneficiary] += mintedShares;
        outstanding += mintedShares;
    }

    function previewDeposit(uint256 assetAmount) public view returns (uint256) {
        uint256 supplySnapshot = totalSupply();
        if (supplySnapshot == 0) {
            return assetAmount;
        }
        return assetAmount * supplySnapshot / totalAssets();
    }

    function totalSupply() public view returns (uint256) {
        return outstanding;
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }
}
