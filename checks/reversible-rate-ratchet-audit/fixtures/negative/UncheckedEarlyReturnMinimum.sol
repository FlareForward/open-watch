// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IUncheckedFloor {
    function read() external view returns (uint256);
}

contract UncheckedEarlyReturnMinimum {
    IUncheckedFloor public source;
    uint256 public level;
    uint256 public owed;
    uint256 public stake;

    function accrue() external {
        uint256 oldLevel = level;
        uint256 live = source.read();
        unchecked {
            if (live >= level) return;
            level = live;
            owed += (oldLevel - level) * stake;
        }
    }
}
