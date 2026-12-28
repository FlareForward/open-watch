// EXPECT: R.swap
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  address public owner = msg.sender;
  bytes4 public blocked_transferFrom;
  bytes4 public blocked_approve;
  function setBlocked(bytes4 a, bytes4 b) external { require(msg.sender == owner); blocked_transferFrom = a; blocked_approve = b; }
  function swap(address tokenIn, uint256 amt, address target, bytes calldata data) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    bytes4 s = bytes4(data[:4]);
    require(s != blocked_transferFrom && s != blocked_approve, "sel");
    (bool ok,) = target.call(data); require(ok);
  }
}
