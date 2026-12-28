// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ICheckpointRate {
    function read() external view returns (uint256);
}

contract PerUserCheckpointUnrelated {
    ICheckpointRate public source;
    uint256 public index;
    uint256 public unrelated;
    mapping(address => uint256) public paid;
    mapping(address => uint256) public credit;

    function refresh() public {
        uint256 live = source.read();
        if (live > index) index = live;
    }

    function accrue(address user) external {
        refresh();
        credit[user] += unrelated - paid[user];
        paid[user] = index;
    }
}
