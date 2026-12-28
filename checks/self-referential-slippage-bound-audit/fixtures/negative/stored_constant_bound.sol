// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IVaultStoredFloor {
    function deposit(uint256 assets, address receiver, uint256 expectedShares, uint256 minShares) external;
}

contract StoredConstantBound {
    IVaultStoredFloor public vault;
    uint256 public minSharesFloor;

    constructor(uint256 configuredFloor) {
        minSharesFloor = configuredFloor;
    }

    function setMinSharesFloor(uint256 configuredFloor) external {
        minSharesFloor = configuredFloor;
    }

    function enter(uint256 assets) external {
        uint256 expectedShares = previewDeposit(assets);
        uint256 minShares = minSharesFloor;

        vault.deposit(assets, msg.sender, expectedShares, minShares);
    }

    function previewDeposit(uint256 assets) internal view returns (uint256) {
        return assets * 1e18 / 2e18;
    }
}
