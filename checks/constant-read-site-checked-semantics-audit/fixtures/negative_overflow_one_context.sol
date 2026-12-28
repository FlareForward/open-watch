// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract NegativeOverflowOneContext {
    uint8 internal constant OVERFLOWING = 2 ** 8;

    function uncheckedOnly() external pure returns (uint8 value) {
        unchecked {
            value = OVERFLOWING;
        }
    }
}
