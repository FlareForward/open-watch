// SPDX-License-Identifier: MIT
// EXPECT: none
// target != every token in use: all parameter tokens and the stored asset are checked (a single check is not enough, see positive/ApertureSingleCheck.sol).
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract TokenCheckRouter {
    IERC20 public immutable asset;

    constructor(IERC20 a) {
        asset = a;
    }

    function swap(address tokenIn, address tokenOut, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        uint256 beforeOut = IERC20(tokenOut).balanceOf(address(this));
        require(target != tokenIn && target != tokenOut && target != address(asset), "target is token");
        (bool ok, ) = target.call(data);
        require(ok);
        require(IERC20(tokenOut).balanceOf(address(this)) >= beforeOut, "slippage");
    }

    function viaState(uint256 amountIn, address target, bytes calldata data) external {
        asset.transferFrom(msg.sender, address(this), amountIn);
        require(target != address(asset), "asset");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
