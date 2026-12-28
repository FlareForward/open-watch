// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface VirtualOffsetAsset {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract VirtualOffsetVault {
    VirtualOffsetAsset public immutable asset;
    mapping(address => uint256) public shareBalance;
    uint256 public shareLedger;

    constructor(VirtualOffsetAsset asset_) {
        asset = asset_;
    }

    function enter(uint256 amount, address receiver) external returns (uint256 minted) {
        uint256 supplySnapshot = totalSupply();
        uint256 assetSnapshot = totalAssets();
        minted = amount * (supplySnapshot + 1000000) / (assetSnapshot + 1);
        asset.transferFrom(msg.sender, address(this), amount);
        shareBalance[receiver] += minted;
        shareLedger += minted;
    }

    function totalSupply() public view returns (uint256) {
        return shareLedger;
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }
}
