// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ICallRate { function rate() external view returns (uint256); }

contract ParameterRateUserCall {
    ICallRate public source;
    uint256 public mark;
    uint256 public paid;

    function harvest() external { _apply(source.rate()); }

    function _apply(uint256 observed) internal {
        uint256 prior = mark;
        mark = observed > mark ? observed : mark;
        _pay(mark - prior);
    }

    function _pay(uint256 amount) internal { paid += amount; }
}
