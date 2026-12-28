// EXPECT: R.swap
// Expected because an approved-target list does not clear caller-written call data.
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  mapping(address => bool) public allowed;
  error No();
  function _check(address t) internal view { if (!allowed[t]) revert No(); }
  function swap(address tokenIn, uint256 amt, address target, bytes calldata data) external {
    address payer = msg.sender;
    IERC20(tokenIn).transferFrom(payer, address(this), amt);
    _check(target);
    (bool ok,) = target.call(data); require(ok);
  }
}
