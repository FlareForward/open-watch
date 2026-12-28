// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface PrincipalLegC {
    function deposit(uint256 assets) external;
}

contract InternalPrincipalAccountingNegative {
    address[] public legs;
    mapping(address => uint256) public inflowMax;
    mapping(address => uint256) public recordedPrincipal;

    function addLeg(address leg, uint256 limit) external {
        legs.push(leg);
        inflowMax[leg] = limit;
    }

    function contribute(address leg, uint256 assets) external {
        require(assets <= inflowMax[leg], "blocked");
        recordedPrincipal[leg] += assets;
        PrincipalLegC(leg).deposit(assets);
    }

    function disableLeg(address leg) external {
        inflowMax[leg] = 0;
    }

    function totalAssets() external view returns (uint256 total) {
        for (uint256 i = 0; i < legs.length; i++) {
            address leg = legs[i];
            total += recordedPrincipal[leg];
        }
    }
}
