// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IStoredRate {
    function read() external view returns (uint256);
}

contract StateRatePlainOverwrite {
    IStoredRate public source;
    uint256 public lastRate;
    uint256 public level;
    uint256 public owed;

    function accrue() external {
        lastRate = source.read();
        level = lastRate;
        owed += level;
    }
}
