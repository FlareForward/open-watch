// EXPECT: R.zap
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  IERC20 public immutable usdc;
  constructor(IERC20 u) { usdc = u; }
  function zap(uint256 amt, address target, bytes calldata data) external {
    usdc.transferFrom(msg.sender, address(this), amt);
    require(usdc.approve(target, amt), "approve");
    (bool ok,) = target.call(data); require(ok);
  }
}
