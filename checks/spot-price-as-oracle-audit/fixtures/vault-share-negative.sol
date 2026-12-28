// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract InternalShareVault {
    uint256 public totalSupply;
    uint256 public totalAssets;
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 assets) external returns (uint256 shares) {
        if (totalSupply == 0 || totalAssets == 0) {
            shares = assets;
        } else {
            shares = assets * totalSupply / totalAssets;
        }
        totalAssets += assets;
        totalSupply += shares;
        balanceOf[msg.sender] += shares;
    }

    function redeem(uint256 shares) external returns (uint256 assets) {
        assets = shares * totalAssets / totalSupply;
        totalAssets -= assets;
        totalSupply -= shares;
        balanceOf[msg.sender] -= shares;
    }
}
