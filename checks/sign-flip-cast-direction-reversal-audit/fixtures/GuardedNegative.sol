// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library SafeCast {
    function toInt128(uint128 value) internal pure returns (int128) {
        require(value <= uint128(type(int128).max), "too large");
        return int128(value);
    }
}

contract GuardedNegative {
    using SafeCast for uint128;

    mapping(address => int256) internal balances;
    int256 internal reserve;

    function guardedRequire(address user, uint128 amount) external {
        require(amount <= uint128(type(int128).max), "too large");
        int128 signed = int128(amount);
        reserve -= signed;
        balances[user] += signed;
    }

    function guardedSafeCast(address user, uint128 units) external {
        int128 signedUnits = SafeCast.toInt128(units);
        reserve -= signedUnits;
        balances[user] += signedUnits;
    }
}
