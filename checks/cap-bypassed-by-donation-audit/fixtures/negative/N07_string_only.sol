// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }
contract Str { string public doc = "function mint(uint a) external { require(underlying.balanceOf(address(this)) + a <= supplyCap); } function rate() public view returns (uint256) { return underlying.balanceOf(address(this)) * 1e18 / totalSupply; }"; }
