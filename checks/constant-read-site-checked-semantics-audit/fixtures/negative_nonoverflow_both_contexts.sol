// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract NegativeNonOverflowBothContexts {
    uint8 internal constant SAFE_VALUE = 255;

    function checkedRead() external pure returns (uint8) {
        return SAFE_VALUE;
    }

    function uncheckedRead() external pure returns (uint8 value) {
        unchecked {
            value = SAFE_VALUE;
        }
    }
}
