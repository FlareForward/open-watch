// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface OrdinaryPortfolioLeg {
    function positionWorth() external view returns (uint256);
}

contract ExternalSummationNoGateNegative {
    address[] public legs;

    function addLeg(address leg) external {
        legs.push(leg);
    }

    function totalAssets() external view returns (uint256 total) {
        for (uint256 i = 0; i < legs.length; i++) {
            address leg = legs[i];
            total += OrdinaryPortfolioLeg(leg).positionWorth();
        }
    }
}
