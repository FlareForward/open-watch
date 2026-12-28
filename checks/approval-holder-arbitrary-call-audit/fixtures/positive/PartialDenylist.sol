// SPDX-License-Identifier: MIT
// EXPECT: PartialRouter.swap
// Denylist covers transferFrom only; approve (and everything else) still reachable.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract PartialRouter {
    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        bytes4 sel = bytes4(data);
        require(sel != IERC20.transferFrom.selector, "no transferFrom");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
