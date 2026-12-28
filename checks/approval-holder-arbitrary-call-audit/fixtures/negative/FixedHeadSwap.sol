// SPDX-License-Identifier: MIT
// EXPECT: none
// Fixed aggregator target and fixed selector; parameters only appear as arguments.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract FixedRouter {
    address public immutable aggregator;
    bytes4 private constant SWAP = 0x12aa3caf;

    constructor(address a) {
        aggregator = a;
    }

    function viaSelector(address tokenIn, uint256 amountIn, uint256 minOut) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        (bool ok, ) = aggregator.call(abi.encodeWithSelector(SWAP, tokenIn, amountIn, minOut));
        require(ok);
    }

    function viaEncode(address tokenIn, uint256 amountIn, bytes calldata extra) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        (bool ok, ) = aggregator.call(abi.encode(tokenIn, amountIn, extra));
        require(ok);
    }

    function viaLocal(address tokenIn, uint256 amountIn) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        bytes memory payload = abi.encodeWithSelector(SWAP, tokenIn, amountIn);
        (bool ok, ) = aggregator.call(payload);
        require(ok);
    }
}
