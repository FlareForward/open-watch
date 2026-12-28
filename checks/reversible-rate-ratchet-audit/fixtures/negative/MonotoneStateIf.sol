// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MonotoneStateIf {
    uint256 public cumulative;
    uint256 public checkpoint;
    uint256 public units;
    uint256 public credit;

    function add(uint256 amount) external { cumulative += amount; }

    function settle(uint256 oldValue) external {
        if (cumulative > checkpoint) checkpoint = cumulative;
        credit += (checkpoint - oldValue) * units;
    }
}
