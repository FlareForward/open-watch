// SPDX-License-Identifier: MIT
// EXPECT: none
// ETH payout: parameter recipient with empty calldata cannot invoke a token function.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract PayoutRouter {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function payout(address payable recipient, uint256 amt) external {
        (bool ok, ) = recipient.call{value: amt}("");
        require(ok);
    }
}
