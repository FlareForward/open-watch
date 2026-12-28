// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract NoCandidates {
    uint256 public value;

    event Stored(uint256 value);

    function store(uint256 newValue) external {
        value = newValue;
        emit Stored(newValue);
    }

    function read() external view returns (uint256) {
        return value;
    }
}
