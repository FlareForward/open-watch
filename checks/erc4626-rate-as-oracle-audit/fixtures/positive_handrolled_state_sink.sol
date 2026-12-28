// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAccountingRateVault {
    function totalAssets() external view returns (uint256);
    function totalSupply() external view returns (uint256);
}

contract HandrolledStateSink {
    IAccountingRateVault public immutable vault;
    uint256 public collateralQuote;

    constructor(IAccountingRateVault vault_) {
        vault = vault_;
    }

    function refreshLimit(uint256 shareAmount) external {
        uint256 assetBase = vault.totalAssets();
        uint256 issuedShares = vault.totalSupply();
        collateralQuote = shareAmount * assetBase / issuedShares;
    }
}
