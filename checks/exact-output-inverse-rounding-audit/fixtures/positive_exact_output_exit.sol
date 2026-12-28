// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ShapedExitPool {
    uint256 private reserveBalance = 1_000_000;
    uint256 private totalShareSupply = 50_000;
    uint256 private constant MAX_OUTPUT_RATIO = 30;

    function exitExactAssetOut(uint256 assetAmountOut, uint256 maxShareAmountIn)
        external
        returns (uint256 shareAmountIn)
    {
        require(assetAmountOut <= reserveBalance * MAX_OUTPUT_RATIO / 100, "output ratio");
        shareAmountIn = calcShareInGivenAssetOut(
            reserveBalance,
            totalShareSupply,
            assetAmountOut
        );
        require(shareAmountIn != 0, "nonzero input");
        require(shareAmountIn <= maxShareAmountIn, "input limit");
        reserveBalance -= assetAmountOut;
        _burnFrom(msg.sender, shareAmountIn);
        _transferAsset(msg.sender, assetAmountOut);
    }

    function calcShareInGivenAssetOut(
        uint256 reserve,
        uint256 supply,
        uint256 assetOut
    ) internal pure returns (uint256) {
        return supply * assetOut / reserve;
    }

    function _burnFrom(address, uint256) internal {}
    function _transferAsset(address, uint256) internal {}
}
