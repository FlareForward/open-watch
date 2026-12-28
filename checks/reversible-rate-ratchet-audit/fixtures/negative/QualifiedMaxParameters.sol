// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library ParameterChoice {
    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}

contract QualifiedMaxParameters {
    uint256 public stored;
    mapping(address => uint256) public weight;
    mapping(address => uint256) public credit;

    function settle(address user, uint256 a, uint256 b, uint256 old) external {
        uint256 selected = ParameterChoice.max(a, b);
        stored = selected;
        credit[user] += (stored - old) * weight[user];
    }
}
