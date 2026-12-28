// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatioVault {
    function totalAssets() external view returns (uint256);
    function totalSupply() external view returns (uint256);
}

contract InlineExternalRatioAlias {
    IRatioVault public vault;
    uint256 public marker = 1e18;
    uint256 public shares;
    uint256 public accrued;

    function settle() external {
        uint256 oldReference = marker;
        uint256 live = vault.totalAssets() * 1e18 / vault.totalSupply();
        if (oldReference <= live) {
            marker = live;
        }
        accrued += shares * (marker - oldReference) / 1e18;
    }
}
