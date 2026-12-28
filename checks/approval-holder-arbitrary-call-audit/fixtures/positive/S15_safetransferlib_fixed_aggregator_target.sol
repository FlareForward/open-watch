// EXPECT: R.swap
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
library SafeTransferLib { function safeTransferFrom(address t, address f, address to, uint256 v) internal { (bool ok,) = t.call(abi.encodeWithSelector(0x23b872dd, f, to, v)); require(ok); } }
contract R {
  address public immutable AGG;
  constructor(address a) { AGG = a; }
  function swap(address tokenIn, uint256 amt, bytes calldata data) external {
    SafeTransferLib.safeTransferFrom(tokenIn, msg.sender, address(this), amt);
    (bool ok,) = AGG.call(data); require(ok);
  }
}
