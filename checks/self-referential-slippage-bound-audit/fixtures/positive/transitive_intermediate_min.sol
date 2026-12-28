// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRouterTransitive {
    function addLiquidity(uint256 amountIn, uint256 amountDesired, uint256 minOut) external;
}

contract TransitiveIntermediateMin {
    IRouterTransitive public router;

    function add(uint256 tokenIn) external {
        uint256 poolQuote = _poolQuote(tokenIn);
        uint256 desiredTokens = poolQuote;
        uint256 threePercent = desiredTokens * 3 / 100;
        uint256 discountedQuote = desiredTokens - threePercent;
        uint256 minOut = discountedQuote;

        router.addLiquidity(tokenIn, desiredTokens, minOut);
    }

    function _poolQuote(uint256 tokenIn) internal view returns (uint256) {
        return tokenIn * 4;
    }
}
