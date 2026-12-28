// EXPECT: none
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  function flash(address tokenIn, uint256 amt, bytes calldata cb) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    (bool ok,) = msg.sender.call(cb); require(ok);
  }
}
