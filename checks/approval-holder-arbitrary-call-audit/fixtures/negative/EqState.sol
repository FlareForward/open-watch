// SPDX-License-Identifier: MIT
// EXPECT: none
// Target pinned to a stored router address (== in require, != in if-revert).
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract PinnedRouter {
    address public immutable uniswapRouter;

    constructor(address r) {
        uniswapRouter = r;
    }

    function viaRequire(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(target == address(uniswapRouter), "router");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaIf(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        if (target != uniswapRouter) revert();
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
