// SPDX-License-Identifier: MIT
// EXPECT: LogicRouter.viaAnd, LogicRouter.viaOr, LogicRouter.viaNegatedAnd
// Expected because an approved-target list does not clear caller-written call data.
// AND, OR-of-allowlists and negated-AND guard shapes that do constrain the target.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract LogicRouter {
    mapping(address => bool) public allowedA;
    mapping(address => bool) public allowedB;

    function viaAnd(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(allowedA[target] && amountIn > 0, "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaOr(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(allowedA[target] || allowedB[target], "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaNegatedAnd(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        if (!allowedA[target] && !allowedB[target]) revert();
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
