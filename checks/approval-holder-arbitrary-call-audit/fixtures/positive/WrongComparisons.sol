// SPDX-License-Identifier: MIT
// EXPECT: CmpRouter.eqToken, CmpRouter.thisZero, CmpRouter.requireSelector, CmpRouter.neState
// target == token (the worst target), target != address(this)/0, target != some stored address, and require(sel == transferFrom) clear nothing.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract CmpRouter {
    IERC20 public immutable asset;
    address public bad;

    constructor(IERC20 a) {
        asset = a;
    }

    function eqToken(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(target == address(asset), "asset only");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function thisZero(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(target != address(this) && target != address(0), "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function neState(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(target != bad, "one bad address");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function requireSelector(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        bytes4 sel = bytes4(data);
        require(sel == IERC20.transferFrom.selector && sel == IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
