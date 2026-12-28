// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract FlooredJoinPool {
    uint256 private reserveBalance = 1_000_000;
    uint256 private totalShareSupply = 50_000;
    uint256 private constant MINIMUM_ASSET_INPUT = 100;

    function joinExactSharesOut(uint256 shareAmountOut, uint256 maxAssetAmountIn)
        external
        returns (uint256 assetAmountIn)
    {
        assetAmountIn = calcAssetInGivenSharesOut(
            reserveBalance,
            totalShareSupply,
            shareAmountOut
        );
        require(assetAmountIn != 0, "nonzero input");
        require(assetAmountIn >= MINIMUM_ASSET_INPUT, "input floor");
        require(assetAmountIn <= maxAssetAmountIn, "input limit");
        reserveBalance += assetAmountIn;
        _pullAsset(msg.sender, assetAmountIn);
        _mint(msg.sender, shareAmountOut);
    }

    function calcAssetInGivenSharesOut(
        uint256 reserve,
        uint256 supply,
        uint256 sharesOut
    ) internal pure returns (uint256) {
        return reserve * sharesOut / supply;
    }

    function _pullAsset(address, uint256) internal {}
    function _mint(address, uint256) internal {}
}
