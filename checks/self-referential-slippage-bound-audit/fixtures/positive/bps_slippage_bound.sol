// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IVaultBps {
    function deposit(uint256 assets, address receiver, uint256 expectedShares, uint256 minShares) external;
}

contract BpsSlippageBound {
    IVaultBps public vault;

    function enter(uint256 assets, uint256 slippageBps) external {
        uint256 expectedShares = previewDeposit(assets);
        uint256 minShares = expectedShares * slippageBps / 10000;

        vault.deposit(assets, msg.sender, expectedShares, minShares);
    }

    function previewDeposit(uint256 assets) internal view returns (uint256) {
        return assets * 1e18 / 2e18;
    }
}
