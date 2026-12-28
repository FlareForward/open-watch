// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Positive4626 {
    function balanceOf(address) external view returns (uint256);
    function transferFrom(address, address, uint256) external returns (bool);
}

contract ERC4626MaxDepositCap {
    IERC20Positive4626 public immutable asset;
    uint256 public totalSupply;
    uint256 public maxTotalAssets = 5_000_000e18;
    mapping(address => uint256) public balanceOf;

    constructor(IERC20Positive4626 asset_) {
        asset = asset_;
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        require(totalAssets() + assets <= maxTotalAssets, "max assets");
        shares = totalSupply == 0 ? assets : assets * totalSupply / totalAssets();
        asset.transferFrom(msg.sender, address(this), assets);
        balanceOf[receiver] += shares;
        totalSupply += shares;
    }

    function convertToAssets(uint256 shares) external view returns (uint256) {
        return totalSupply == 0 ? shares : shares * totalAssets() / totalSupply;
    }
}

