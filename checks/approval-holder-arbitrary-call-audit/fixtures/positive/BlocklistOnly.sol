// SPDX-License-Identifier: MIT
// EXPECT: BlockRouter.swap
// A blocklist cannot enumerate every token: !blocked[target] is not an allowlist.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract BlockRouter {
    mapping(address => bool) public blocked;

    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(!blocked[target], "blocked");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
