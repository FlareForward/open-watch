// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IUncheckedProbe { function sample() external view returns (uint256); }

contract UncheckedGuard {
    IUncheckedProbe public probe;
    uint256 public checkpoint = 1e18;
    uint256 public units;
    uint256 public credit;

    function settle(uint256 oldValue) external {
        uint256 observed = probe.sample();
        unchecked {
            if (checkpoint < observed) checkpoint = observed;
            credit += (checkpoint - oldValue) * units / 1e18;
        }
    }
}
