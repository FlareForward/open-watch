// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract NonDirectionalNegative {
    event Observed(int128 seen);

    function preview(uint128 sample) external returns (int128) {
        int128 narrowed = int128(sample);
        int128 doubled = narrowed + 1;
        emit Observed(doubled);
        return doubled;
    }
}
