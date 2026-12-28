// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IBoundedView {
    function inspect() external view returns (uint256);
}

contract MinimumCap {
    IBoundedView public source;
    uint256 public cap = 2e18;
    uint256 public bounded;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(address user, uint256 prior) external {
        uint256 fresh = source.inspect();
        bounded = min(fresh, cap);
        credit[user] += (bounded - prior) * units[user];
    }

    function min(uint256 a, uint256 b) internal pure returns (uint256) {
        return a < b ? a : b;
    }
}
