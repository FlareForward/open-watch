// SPDX-License-Identifier: MIT
pragma solidity ^0.6.12;

contract BrokenFixture {
    function cannotParse(uint256 value) external pure returns (uint256) {
        if (value > 1) {
            return value;
    }
}
