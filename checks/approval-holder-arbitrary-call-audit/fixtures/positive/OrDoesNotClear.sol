// SPDX-License-Identifier: MIT
// EXPECT: OrRouter.swap
// allowed[target] || admin is not a guarantee about target when the admin branch is taken.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract OrRouter {
    mapping(address => bool) public allowedTargets;
    address public owner;

    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(allowedTargets[target] || msg.sender == owner, "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
