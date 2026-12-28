// SPDX-License-Identifier: MIT
// EXPECT: RevertRouter.swap, RevertRouter.viaReturn, RevertRouter.viaAssert
// Expected because an approved-target list does not clear caller-written call data.
// if (!allowed[target]) revert / return patterns and assert().
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract RevertRouter {
    error NotAllowed();
    mapping(address => bool) public allowedTargets;

    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        if (!allowedTargets[target]) revert NotAllowed();
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaReturn(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        if (!allowedTargets[target]) return;
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaAssert(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        assert(allowedTargets[target]);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
