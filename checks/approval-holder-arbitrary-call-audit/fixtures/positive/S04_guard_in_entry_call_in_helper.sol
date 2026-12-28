// EXPECT: R._exec
// Expected because an approved-target list does not clear caller-written call data.
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  mapping(address => bool) public allowed;
  function _exec(address t, bytes calldata d) internal { (bool ok,) = t.call(d); require(ok); }
  function swap(address tokenIn, uint256 amt, address target, bytes calldata data) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    require(allowed[target], "t");
    _exec(target, data);
  }
}
