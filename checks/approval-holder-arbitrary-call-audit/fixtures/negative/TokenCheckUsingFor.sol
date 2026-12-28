// SPDX-License-Identifier: MIT
// EXPECT: none
// Token identified only by a using-for transfer helper (tokenIn.safeTransferFrom), then target != tokenIn.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

library TransferHelper {
    function safeTransferFrom(address token, address from, address to, uint256 value) internal {
        (bool ok, ) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, value));
        require(ok);
    }
}

contract UsingForRouter {
    using TransferHelper for address;

    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        tokenIn.safeTransferFrom(msg.sender, address(this), amountIn);
        require(target != tokenIn, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
