// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IGuardedRateVault {
    function convertToAssets(uint256 shares) external view returns (uint256);
}

contract GuardedRateFlow {
    IGuardedRateVault public immutable vault;
    uint256 public immutable checkpointUnits;
    uint256 public constant MAX_RATE_MOVE_BPS = 500;

    constructor(IGuardedRateVault vault_, uint256 checkpointUnits_) {
        vault = vault_;
        checkpointUnits = checkpointUnits_;
    }

    function getUnderlyingPrice(address, uint256 shares) external view returns (uint256) {
        uint256 boundedUnits = vault.convertToAssets(1e18);
        uint256 lowerBound = checkpointUnits * (10_000 - MAX_RATE_MOVE_BPS) / 10_000;
        uint256 upperBound = checkpointUnits * (10_000 + MAX_RATE_MOVE_BPS) / 10_000;
        boundedUnits = min(max(boundedUnits, lowerBound), upperBound);
        return shares * boundedUnits / 1e18;
    }

    function min(uint256 a, uint256 b) internal pure returns (uint256) {
        return a < b ? a : b;
    }

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}
