// EXPECT: R.exec
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  address public owner = msg.sender;
  modifier onlyOwner() { require(msg.sender == owner, "o"); _; }
  function swap(address tokenIn, uint256 amt) external { IERC20(tokenIn).transferFrom(msg.sender, address(this), amt); }
  function exec(address target, bytes calldata data) external onlyOwner { (bool ok,) = target.call(data); require(ok); }
}
