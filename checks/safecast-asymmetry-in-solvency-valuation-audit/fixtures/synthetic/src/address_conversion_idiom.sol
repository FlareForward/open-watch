// SPDX-License-Identifier: MIT
pragma solidity ^0.6.12;

library SafeCast {
    function toUint128(uint256 value) internal pure returns (uint128) {
        require(value <= uint128(-1), "overflow");
        return uint128(value);
    }
}

contract AddressConversionIdiomIsSafe {
    function collateralKeyValue(bytes32 seed, uint256 rate) external pure returns (uint128) {
        uint160 encoded = uint160(uint256(seed));
        address account = address(uint160(uint256(seed)));
        account;
        return SafeCast.toUint128(rate + uint256(encoded));
    }
}
