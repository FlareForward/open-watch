// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ShapedJoinPool {
    uint256 private reserveBalance = 1_000_000;
    uint256 private totalShareSupply = 50_000;
    uint256 private constant MAX_INPUT_RATIO = 30;
    uint256 private constant MAX_OUTPUT_RATIO = 30;
    uint256 private constant MIN_RESERVE = 100;

    function configure(uint256 newReserve) external {
        require(newReserve >= MIN_RESERVE, "reserve floor");
        reserveBalance = newReserve;
    }

    function joinExactSharesOut(uint256 shareAmountOut, uint256 maxAssetAmountIn)
        external
        returns (uint256 assetAmountIn)
    {
        require(shareAmountOut <= totalShareSupply * MAX_OUTPUT_RATIO / 100, "output ratio");
        assetAmountIn = calcAssetInGivenSharesOut(
            reserveBalance,
            totalShareSupply,
            shareAmountOut
        );
        require(assetAmountIn != 0, "nonzero input");
        require(assetAmountIn <= maxAssetAmountIn, "input limit");
        require(assetAmountIn <= reserveBalance * MAX_INPUT_RATIO / 100, "input ratio");
        reserveBalance += assetAmountIn;
        _pullAsset(msg.sender, assetAmountIn);
        _mint(msg.sender, shareAmountOut);
    }

    function withdraw(uint256 assetAmount) external {
        reserveBalance -= assetAmount;
        _transferAsset(msg.sender, assetAmount);
    }

    function calcAssetInGivenSharesOut(
        uint256 reserve,
        uint256 supply,
        uint256 sharesOut
    ) internal pure returns (uint256) {
        return reserve * sharesOut / supply;
    }

    function _pullAsset(address, uint256) internal {}
    function _transferAsset(address, uint256) internal {}
    function _mint(address, uint256) internal {}
}
