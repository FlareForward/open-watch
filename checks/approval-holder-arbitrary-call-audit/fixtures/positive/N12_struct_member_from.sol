// EXPECT: LOP.fill
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
struct Order { address maker; address token; uint256 amount; }
contract LOP {
  function fill(Order calldata o, address target, bytes calldata interaction) external {
    IERC20(o.token).transferFrom(o.maker, msg.sender, o.amount);
    (bool ok,) = target.call(interaction); require(ok);
  }
}
