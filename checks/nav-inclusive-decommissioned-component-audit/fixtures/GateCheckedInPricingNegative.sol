// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface PricedLegA {
    function deposit(uint256 assets) external;
    function balanceOf(address owner) external view returns (uint256);
    function convertToAssets(uint256 shares) external view returns (uint256);
}

contract GateCheckedInPricingNegative {
    address[] public legs;
    mapping(address => uint256) public intake;

    function addLeg(address leg, uint256 limit) external {
        legs.push(leg);
        intake[leg] = limit;
    }

    function moveIn(address leg, uint256 assets) external {
        require(assets <= intake[leg], "blocked");
        PricedLegA(leg).deposit(assets);
    }

    function shutLeg(address leg) external {
        intake[leg] = 0;
    }

    function totalAssets() external view returns (uint256 total) {
        for (uint256 i = 0; i < legs.length; i++) {
            address leg = legs[i];
            if (intake[leg] == 0) {
                continue;
            }
            uint256 shares = PricedLegA(leg).balanceOf(address(this));
            total += PricedLegA(leg).convertToAssets(shares);
        }
    }
}
