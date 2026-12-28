// EXPECT: R.swap
// Expected because an approved-target list does not clear caller-written call data.
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
interface ISig { struct TP { address token; uint256 amount; } struct Permit { TP permitted; uint256 nonce; uint256 deadline; } struct Det { address to; uint256 requestedAmount; }
  function permitTransferFrom(Permit calldata p, Det calldata d, address owner, bytes calldata sig) external; }
contract R {
  ISig public immutable permit2; mapping(address => bool) public allowed;
  constructor(ISig p) { permit2 = p; }
  function swap(ISig.Permit calldata p, bytes calldata sig, address target, bytes calldata data) external {
    permit2.permitTransferFrom(p, ISig.Det(address(this), p.permitted.amount), msg.sender, sig);
    require(allowed[target], "t");
    (bool ok,) = target.call(data); require(ok);
  }
}
