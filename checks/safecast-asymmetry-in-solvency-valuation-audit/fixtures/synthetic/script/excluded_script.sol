// SPDX-License-Identifier: MIT
pragma solidity ^0.6.12;

contract ExcludedScriptPath {
    function collateralValue(int256 x, uint256 r) external pure returns (uint128) {
        uint128 clipped = uint128(abs(x));
        return SafeCast.toUint128(r * clipped);
    }

    function abs(int256 x) internal pure returns (uint256) {
        return uint256(x < 0 ? -x : x);
    }
}
