// EXPECT: R.swap
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
interface IAllowanceTransfer { function transferFrom(address from, address to, uint160 amount, address token) external; }
contract R {
  IAllowanceTransfer public immutable permit2;
  constructor(IAllowanceTransfer p) { permit2 = p; }
  function swap(address token, uint160 amt, address target, bytes calldata data) external {
    permit2.transferFrom(msg.sender, address(this), amt, token);
    (bool ok,) = target.call(data); require(ok);
  }
}
