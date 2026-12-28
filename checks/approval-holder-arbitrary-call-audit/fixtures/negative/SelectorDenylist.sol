// SPDX-License-Identifier: MIT
// EXPECT: none
// Selector denylist covering transferFrom and approve (ERC20 contract), in each spelling.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract DenyRouter {
    bytes4 private constant TRANSFER_FROM = 0x23b872dd;
    bytes4 private constant APPROVE = 0x095ea7b3;

    function viaMembers(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        bytes4 sel = bytes4(data);
        require(sel != IERC20.transferFrom.selector && sel != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaHex(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(bytes4(data[:4]) != 0x23b872dd, "transferFrom");
        require(bytes4(data[:4]) != 0x095ea7b3, "approve");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaConstants(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        bytes4 sel = bytes4(data);
        if (sel == TRANSFER_FROM || sel == APPROVE) revert();
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
