// EXPECT: R.deposit
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
interface IERC1155 { function safeTransferFrom(address,address,uint256,uint256,bytes calldata) external; }
contract R {
  function deposit(IERC1155 c, uint256 id, uint256 amt, address target, bytes calldata data) external {
    c.safeTransferFrom(msg.sender, address(this), id, amt, "");
    bytes4 s = bytes4(data[:4]);
    require(s != IERC20.transferFrom.selector && s != IERC20.approve.selector, "sel");
    (bool ok,) = target.call(data); require(ok);
  }
}
