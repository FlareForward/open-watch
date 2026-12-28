// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract InitialLiquidityPool {
    uint256 private constant MINIMUM_LIQUIDITY = 1_000;
    uint256 private totalShareSupply;

    function mint(uint256 depositedAssets) external returns (uint256 mintedShares) {
        _pullAsset(msg.sender, depositedAssets);
        mintedShares = depositedAssets;
        if (totalShareSupply == 0) {
            _mint(address(0), MINIMUM_LIQUIDITY);
            mintedShares -= MINIMUM_LIQUIDITY;
        }
        totalShareSupply += mintedShares;
        _mint(msg.sender, mintedShares);
    }

    function _pullAsset(address, uint256) internal {}
    function _mint(address, uint256) internal {}
}
