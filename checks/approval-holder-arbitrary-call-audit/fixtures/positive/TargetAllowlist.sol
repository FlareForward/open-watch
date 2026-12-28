// SPDX-License-Identifier: MIT
// EXPECT: AllowRouter.swap
// Expected because an approved-target list does not clear caller-written call data.
// Positive target allowlist mapping checked before the call.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract AllowRouter {
    mapping(address => bool) public allowedTargets;

    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(allowedTargets[target], "target not allowed");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
