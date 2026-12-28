// SPDX-License-Identifier: MIT
pragma solidity ^0.6.12;

library SafeCast {
    function toUint128(uint256 value) internal pure returns (uint128) {
        require(value <= uint128(-1), "overflow");
        return uint128(value);
    }
}

library SafeMath {
    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        return a * b;
    }

    function div(uint256 a, uint256 b) internal pure returns (uint256) {
        return a / b;
    }
}

contract SyntheticSolvencyValuationPositive {
    using SafeMath for uint256;

    function collateralDebtValue(int256 exposure, uint256 oracleRate, uint256 scale) external pure returns (int256) {
        uint128 clippedMagnitude = uint128(abs(exposure));
        uint128 checkedMagnitude = SafeCast.toUint128(oracleRate.mul(clippedMagnitude).div(scale));
        int256 result = int256(checkedMagnitude);
        return exposure < 0 ? -result : result;
    }

    function abs(int256 value) internal pure returns (uint256) {
        return uint256(value < 0 ? -value : value);
    }
}
