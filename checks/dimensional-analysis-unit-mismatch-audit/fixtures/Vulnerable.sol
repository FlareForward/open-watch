// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract VulnerableQuoteMinter {
    uint256 public totalShares;
    mapping(address => uint256) public shareBalance;

    // priceWad is quote tokens per asset token, scaled by 1e18.
    function deposit(uint256 assetAmount, uint256 priceWad) external returns (uint256 mintedShares) {
        mintedShares = assetAmount * priceWad;
        shareBalance[msg.sender] += mintedShares;
        totalShares += mintedShares;
    }
}
