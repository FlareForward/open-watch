// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract PositiveOverflowBothContexts {
    uint8 internal constant OVERFLOWING = 255 + 1;

    function checkedRead() external pure returns (uint8) {
        return OVERFLOWING;
    }

    function uncheckedRead() external pure returns (uint8 value) {
        unchecked {
            value = OVERFLOWING;
        }
    }
}
