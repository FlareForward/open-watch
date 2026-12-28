// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ViewOnly {
    function readValue() external pure returns (uint256) {
        return 1;
    }
}
