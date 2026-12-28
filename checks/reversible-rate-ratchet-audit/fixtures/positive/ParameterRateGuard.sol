// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IGuardRate { function rate() external view returns (uint256); }

contract ParameterRateGuard {
    IGuardRate public source;
    uint256 public mark;
    uint256 public accrued;

    function harvest() external { _apply(source.rate()); }

    function _apply(uint256 observed) internal {
        uint256 prior = mark;
        if (observed > mark) mark = observed;
        accrued += mark - prior;
    }
}
