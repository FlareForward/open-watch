// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ConstructorOnlyRatio {
    uint256 public assets;
    uint256 public shares;
    uint256 public highWater;
    uint256 public credit;

    constructor(uint256 initialAssets, uint256 initialShares) {
        assets = initialAssets;
        shares = initialShares;
    }

    function observe() external {
        uint256 oldHighWater = highWater;
        uint256 quote = assets * 1e18 / shares;
        highWater = quote > highWater ? quote : highWater;
        credit += highWater - oldHighWater;
    }
}
