// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRouterCallerMin {
    function swapExact(uint256 amountIn, uint256 quotedOut, uint256 amountOutMin) external;
}

contract CallerSuppliedMinParameter {
    IRouterCallerMin public router;

    function swapWithCallerMin(uint256 amountIn, uint256 callerMinOut) external {
        uint256 quotedOut = _quote(amountIn);
        uint256 amountOutMin = callerMinOut;

        router.swapExact(amountIn, quotedOut, amountOutMin);
    }

    function _quote(uint256 amountIn) internal view returns (uint256) {
        return amountIn * 98 / 100;
    }
}
