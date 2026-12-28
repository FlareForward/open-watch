// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IFlexibleUnits {
    function decimals() external view returns (uint8);
}

contract UnrelatedSettlementBook {
    mapping(address => uint256) public ledger;

    function settle(address gauge, uint256 quanta, uint256 scalar) external returns (uint256 credited) {
        uint8 exponent = IFlexibleUnits(gauge).decimals();
        uint256 denominator = 10 ** exponent;
        credited = quanta * scalar / denominator;
        ledger[msg.sender] += credited;
    }
}
