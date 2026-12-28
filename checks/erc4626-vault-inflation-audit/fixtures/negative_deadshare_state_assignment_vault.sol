// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Like {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract DeadShareMitigatedVault {
    IERC20Like public immutable asset;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    constructor(IERC20Like token) {
        asset = token;
        balanceOf[address(0)] = 1000;
        totalSupply = 1000;
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        uint256 supply = totalSupply;
        uint256 totalAssets = asset.balanceOf(address(this));
        shares = supply == 0 ? assets : assets * supply / totalAssets;
        require(asset.transferFrom(msg.sender, address(this), assets), "transfer failed");
        balanceOf[msg.sender] += shares;
        totalSupply = supply + shares;
    }
}
