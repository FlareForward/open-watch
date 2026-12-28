// EXPECT: R.zap
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); }
contract R {
  function zap(IERC20 usdc, uint256 amt, address target, bytes calldata data) external {
    usdc.transferFrom(msg.sender, address(this), amt);
    require(usdc.approve(target, amt), "approve");
    (bool ok,) = target.call(data); require(ok);
  }
}
