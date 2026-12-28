// SPDX-License-Identifier: MIT
// EXPECT: NestRouter.swap
// Expected because an approved-target list does not clear caller-written call data.
// Top-level guard dominates a call nested in an unrelated if block.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract NestRouter {
    mapping(address => bool) public allowedTargets;

    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data, uint256 value) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(allowedTargets[target], "target");
        if (value > 0) {
            (bool ok, ) = target.call{value: value}(data);
            require(ok);
        }
    }
}
