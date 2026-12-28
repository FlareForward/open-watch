// EXPECT: R.swap
// Expected because an approved-target list does not clear caller-written call data.
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
interface IReg { function isApproved(address) external view returns (bool); }
contract R {
  IReg public immutable reg;
  constructor(IReg r) { reg = r; }
  function swap(address tokenIn, uint256 amt, address target, bytes calldata data) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    require(reg.isApproved(target), "t");
    (bool ok,) = target.call(data); require(ok);
  }
}
