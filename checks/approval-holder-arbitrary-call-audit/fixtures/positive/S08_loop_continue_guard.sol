// EXPECT: R.multi
// Expected because an approved-target list does not clear caller-written call data.
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  mapping(address => bool) public allowed;
  function multi(address tokenIn, uint256 amt, address[] calldata ts, bytes[] calldata ds) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    for (uint256 i = 0; i < ts.length; i++) {
      address t = ts[i];
      if (!allowed[t]) continue;
      (bool ok,) = t.call(ds[i]); require(ok);
    }
  }
}
