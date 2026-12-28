// SPDX-License-Identifier: MIT
// EXPECT: SuffixRouter.eqTrue, SuffixRouter.neFalse, SuffixRouter.gtZero, SuffixRouter.neZero
// Expected because an approved-target list does not clear caller-written call data.
// Allowlist mapping read with == true, != false, > 0 and != 0.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract SuffixRouter {
    mapping(address => bool) public flags;
    mapping(address => uint256) public limits;

    function eqTrue(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(flags[target] == true, "t");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function neFalse(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(flags[target] != false, "t");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function gtZero(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(limits[target] > 0, "t");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function neZero(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(limits[target] != 0, "t");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
