// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAliasFloor {
    function read() external view returns (uint256);
}

contract AliasCopyOfCopyMinimum {
    IAliasFloor public source;
    uint256 public level;
    uint256 public owed;
    uint256 public stake;

    function accrue() external {
        uint256 first = level;
        uint256 working = first;
        uint256 live = source.read();
        if (live < working) working = live;
        level = working;
        owed += (first - level) * stake;
    }
}
