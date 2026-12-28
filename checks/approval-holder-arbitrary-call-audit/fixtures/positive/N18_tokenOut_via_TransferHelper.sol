// EXPECT: R.swap
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
library TransferHelper { function safeTransfer(address t, address to, uint256 v) internal { (bool ok,) = t.call(abi.encodeWithSelector(0xa9059cbb, to, v)); require(ok); } }
contract R {
  function swap(address tokenIn, address tokenOut, uint256 amt, address target, bytes calldata data) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    require(target != tokenIn, "in");
    (bool ok,) = target.call(data); require(ok);
    TransferHelper.safeTransfer(tokenOut, msg.sender, amt);
  }
}
