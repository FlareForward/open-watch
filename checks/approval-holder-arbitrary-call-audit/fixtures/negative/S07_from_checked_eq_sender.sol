// EXPECT: none
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  function pull(address token, address from, uint256 amt) external {
    require(from == msg.sender, "from");
    (bool ok,) = token.call(abi.encodeWithSelector(0x23b872dd, from, address(this), amt)); require(ok);
  }
}
