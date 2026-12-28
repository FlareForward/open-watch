// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AliasParameterTernary {
    uint256 public boundary;
    uint256 public reward;

    function settle(uint256 proposed) external {
        uint256 oldBoundary = boundary;
        boundary = proposed >= oldBoundary ? proposed : oldBoundary;
        reward += boundary - oldBoundary;
    }
}
