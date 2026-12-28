// EXPECT: R.withHook
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  modifier withHook(address hook, bytes memory hd) { _; (bool ok,) = hook.call(hd); require(ok); }
  function swap(address tokenIn, uint256 amt, address hook, bytes memory hd) external withHook(hook, hd) {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
  }
}
