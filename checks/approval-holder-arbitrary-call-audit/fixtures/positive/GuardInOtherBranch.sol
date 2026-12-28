// SPDX-License-Identifier: MIT
// EXPECT: BranchRouter.swap, BranchRouter.viaConditionalHelper, BranchRouter.viaNestedRevert
// Allowlist checks that live in a branch that does not enclose the call (inline require, conditional helper call, nested if-revert).
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract BranchRouter {
    mapping(address => bool) public allowedTargets;

    function _validate(address t) internal view {
        require(allowedTargets[t], "target");
    }

    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data, bool strict) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        if (strict) {
            require(allowedTargets[target], "target");
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaConditionalHelper(address tokenIn, uint256 amountIn, address target, bytes calldata data, bool strict) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        if (strict) _validate(target);
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaNestedRevert(address tokenIn, uint256 amountIn, address target, bytes calldata data, bool strict) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        if (strict) {
            if (!allowedTargets[target]) revert();
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
