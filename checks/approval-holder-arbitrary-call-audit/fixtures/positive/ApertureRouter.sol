// SPDX-License-Identifier: MIT
// EXPECT: ApertureRouter.execute
// Aperture shape: the input-token balance check passes while a different approved token is drained through target.call(data).
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract ApertureRouter {
    function execute(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        address target,
        bytes calldata data,
        uint256 minOut
    ) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        uint256 beforeIn = IERC20(tokenIn).balanceOf(address(this));
        uint256 beforeOut = IERC20(tokenOut).balanceOf(address(this));
        (bool ok, ) = target.call(data);
        require(ok);
        // input token balance is unchanged, so this passes even if USDC of every approver was drained
        require(IERC20(tokenIn).balanceOf(address(this)) >= beforeIn, "input shrank");
        require(IERC20(tokenOut).balanceOf(address(this)) >= beforeOut + minOut, "slippage");
    }
}
