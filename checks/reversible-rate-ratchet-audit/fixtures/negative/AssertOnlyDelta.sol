// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAssertedRate { function rate() external view returns (uint256); }

contract AssertOnlyDelta {
    IAssertedRate public source;
    uint256 public mark;

    function update() external {
        uint256 prior = mark;
        uint256 observed = source.rate();
        mark = observed > mark ? observed : mark;
        assert(mark - prior < 1e30);
    }
}
