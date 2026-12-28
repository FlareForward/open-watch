// SPDX-License-Identifier: MIT
// EXPECT: LateRouter.swap
// The allowlist check runs after the call, so it does not constrain it.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract LateRouter {
    mapping(address => bool) public allowedTargets;

    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        (bool ok, ) = target.call(data);
        require(ok);
        require(allowedTargets[target], "late");
    }
}
