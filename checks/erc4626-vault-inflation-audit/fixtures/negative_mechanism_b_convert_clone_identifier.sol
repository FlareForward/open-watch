// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MechanismBConvertCloneIdentifier {
    function convertToSharesCloneDeterministic(uint256 amount) external pure returns (uint256) {
        return amount + 1;
    }
}
