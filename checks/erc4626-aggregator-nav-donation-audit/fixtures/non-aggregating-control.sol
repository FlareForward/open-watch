// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAssetToken {
    function balanceOf(address account) external view returns (uint256);
}

contract PlainSingleVault {
    IAssetToken public immutable asset;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    constructor(IAssetToken asset_) {
        asset = asset_;
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        uint256 supply = totalSupply;
        uint256 nav = totalAssets();
        shares = supply == 0 ? assets : assets * supply / nav;
        balanceOf[msg.sender] += shares;
        totalSupply = supply + shares;
    }

    function redeem(uint256 shares) external returns (uint256 assets) {
        assets = shares * totalAssets() / totalSupply;
        balanceOf[msg.sender] -= shares;
        totalSupply -= shares;
    }
}
