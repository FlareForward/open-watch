// SPDX-License-Identifier: MIT
// EXPECT: AliasRouter.forward, AliasRouter.reverse
// Expected because an approved-target list does not clear caller-written call data.
// Guard names the parameter and the call uses a local copy, and the reverse.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract AliasRouter {
    mapping(address => bool) public allowedTargets;

    function forward(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        address t = target;
        require(allowedTargets[target], "target");
        (bool ok, ) = t.call(data);
        require(ok);
    }

    function reverse(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        address t = target;
        require(allowedTargets[t], "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
