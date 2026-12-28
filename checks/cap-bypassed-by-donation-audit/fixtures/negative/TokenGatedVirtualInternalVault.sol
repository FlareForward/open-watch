// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20NegativeVirtual {
    function transferFrom(address, address, uint256) external returns (bool);
}

contract TokenGatedVirtualInternalVault {
    IERC20NegativeVirtual public immutable asset;
    address public immutable approvedRouter;
    uint256 public totalSupply;
    uint256 public accountedAssets;
    uint256 public maxTotalAssets = 5_000_000e18;
    uint256 internal constant virtualShares = 1e6;
    uint256 internal constant virtualAssets = 1;
    mapping(address => uint256) public balanceOf;

    constructor(IERC20NegativeVirtual asset_, address approvedRouter_) {
        asset = asset_;
        approvedRouter = approvedRouter_;
    }

    function totalAssets() public view returns (uint256) {
        return accountedAssets;
    }

    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        require(msg.sender == approvedRouter, "router only");
        require(accountedAssets + assets <= maxTotalAssets, "max assets");
        shares = assets * (totalSupply + virtualShares) / (accountedAssets + virtualAssets);
        asset.transferFrom(msg.sender, address(this), assets);
        accountedAssets += assets;
        balanceOf[receiver] += shares;
        totalSupply += shares;
    }

    function convertToAssets(uint256 shares) external view returns (uint256) {
        return shares * (accountedAssets + virtualAssets) / (totalSupply + virtualShares);
    }
}

