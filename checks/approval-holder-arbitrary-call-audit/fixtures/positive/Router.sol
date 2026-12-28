// SPDX-License-Identifier: MIT
// EXPECT: Router.swap
// Seeded SwapNet-shape router (spec Router.sol): transferFrom pull + target.call(data) with only a post-call balance check.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract Router {
    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data, uint256 minOut) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        uint256 balBefore = IERC20(tokenIn).balanceOf(address(this));
        (bool ok, ) = target.call(data);
        require(ok, "call failed");
        require(IERC20(tokenIn).balanceOf(address(this)) >= balBefore - minOut, "balance");
    }
}
