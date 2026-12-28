// EXPECT: R.swap
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  mapping(address => bool) public allowed;
  function _check(address t, uint256 mode) internal view { if (mode == 1) { require(allowed[t], "t"); } }
  function swap(address tokenIn, uint256 amt, uint256 mode, address target, bytes calldata data) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    _check(target, mode);
    (bool ok,) = target.call(data); require(ok);
  }
}
