// SPDX-License-Identifier: MIT
// EXPECT: none
// Low-level safeTransfer: parameter token, fixed transfer selector.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract SweepRouter {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function refund(address token, address to, uint256 amt) external {
        (bool ok, ) = token.call(abi.encodeWithSelector(IERC20.transfer.selector, to, amt));
        require(ok);
    }
}
