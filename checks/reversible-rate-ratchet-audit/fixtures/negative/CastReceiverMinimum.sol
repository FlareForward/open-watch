// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ICastFloor {
    function read() external view returns (uint256);
}

contract CastReceiverMinimum {
    address public endpoint;
    uint256 public level;
    uint256 public owed;
    uint256 public stake;

    function accrue() external {
        uint256 oldLevel = level;
        uint256 live = ICastFloor(endpoint).read();
        if (live < level) level = live;
        owed += (oldLevel - level) * stake;
    }
}
