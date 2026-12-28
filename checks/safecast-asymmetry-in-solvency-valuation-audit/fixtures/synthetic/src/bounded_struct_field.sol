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
}

contract BoundedStructFieldIsSafe {
    using SafeMath for uint256;

    struct DebtBucket {
        uint64 units;
    }

    function collateralValue(DebtBucket memory bucket, uint256 oracleRate) external pure returns (uint128) {
        uint128 widenedUnits = uint128(bucket.units);
        return SafeCast.toUint128(oracleRate.mul(widenedUnits));
    }
}
