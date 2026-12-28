// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0;

library SafeCast {
    function toUint128(uint256 value) internal pure returns (uint128) {
        require(value <= type(uint128).max, "overflow");
        return uint128(value);
    }
}

contract Solidity08CastsStillTruncate {
    function riskValue(int256 exposure, uint256 oracleRate, uint256 scale) external pure returns (uint128) {
        uint128 clippedMagnitude = uint128(abs(exposure));
        return SafeCast.toUint128((oracleRate * clippedMagnitude) / scale);
    }

    function abs(int256 value) internal pure returns (uint256) {
        return uint256(value < 0 ? -value : value);
    }
}
