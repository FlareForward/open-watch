// EXPECT: none
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
interface ISwap { function swap(uint256) external; }
contract R {
  function swap(address tokenIn, uint256 amt, address target, bytes calldata data) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    require(bytes4(data[:4]) == ISwap.swap.selector, "sel");
    (bool ok,) = target.call(data); require(ok);
  }
}
