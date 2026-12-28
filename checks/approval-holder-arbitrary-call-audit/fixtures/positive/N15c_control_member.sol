// EXPECT: R.execCall
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  function execCall(address t, bytes memory d) internal { (bool ok,) = t.call(d); require(ok); }
  function swap(address tokenIn, uint256 amt, address target, bytes memory data) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    execCall(target, data);
  }
}
