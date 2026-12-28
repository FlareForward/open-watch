// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRouterTwap {
    function addLiquidity(uint256 amountIn, uint256 amountDesired, uint256 minOut) external;
}

interface ITwapOracle {
    function consult(uint256 amountIn) external view returns (uint256);
}

contract IndependentTwapBound {
    IRouterTwap public router;
    ITwapOracle public oracle;

    function add(uint256 amountIn) external {
        uint256 spotQuote = _spotQuote(amountIn);
        uint256 twapReference = oracle.consult(amountIn);
        uint256 minOut = twapReference * 97 / 100;

        router.addLiquidity(amountIn, spotQuote, minOut);
    }

    function _spotQuote(uint256 amountIn) internal view returns (uint256) {
        return amountIn * 2;
    }
}
