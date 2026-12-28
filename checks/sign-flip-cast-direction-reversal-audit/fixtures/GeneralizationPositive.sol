// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract GeneralizationPositive {
    mapping(address => int256) internal balances;

    function settle(address account, uint256 delta) external {
        int256 moved = int256(delta);
        if (moved < 0) {
            balances[account] -= moved;
        } else {
            balances[account] += moved;
        }
    }
}
