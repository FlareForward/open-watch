// SPDX-License-Identifier: MIT
// EXPECT: none
// Comparisons written with the target on the right-hand side.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract FlippedRouter {
    address public immutable uniswapRouter;

    constructor(address r) {
        uniswapRouter = r;
    }

    function eqFlipped(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(uniswapRouter == target, "router");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function tokFlipped(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(tokenIn != target, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function selFlipped(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        bytes4 sel = bytes4(data);
        require(IERC20.transferFrom.selector != sel && IERC20.approve.selector != sel, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
