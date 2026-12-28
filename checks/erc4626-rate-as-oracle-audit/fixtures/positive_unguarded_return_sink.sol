// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IReturnRateVault {
    function convertToAssets(uint256 shares) external view returns (uint256);
}

contract UnguardedReturnSink {
    IReturnRateVault public immutable vault;
    mapping(address => uint256) public accountShares;

    constructor(IReturnRateVault vault_) {
        vault = vault_;
    }

    function getUnderlyingPrice(address account) external view returns (uint256) {
        uint256 unitsPerVaultShare = vault.convertToAssets(1e18);
        return accountShares[account] * unitsPerVaultShare / 1e18;
    }
}
