// EXPECT: R.multi
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  mapping(address => bool) public allowed;
  function multi(address tokenIn, uint256 amt, address target, bytes[] calldata datas) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    require(allowed[target], "target");
    for (uint256 i = 0; i < datas.length; i++) {
      (bool ok,) = target.call(datas[i][32:]); require(ok);
      target = abi.decode(datas[i][:32], (address));
    }
  }
}
