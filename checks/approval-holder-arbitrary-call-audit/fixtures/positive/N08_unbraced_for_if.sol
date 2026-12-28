// EXPECT: R.swap
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  mapping(address => bool) public allowed;
  error No();
  function swap(address tokenIn, uint256 amt, uint256 n, address target, bytes calldata data) external {
    IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
    for (uint256 i = 0; i < n; i++) if (!allowed[target]) revert No();
    (bool ok,) = target.call(data); require(ok);
  }
}
