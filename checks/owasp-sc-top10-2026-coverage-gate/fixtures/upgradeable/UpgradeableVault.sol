// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract UpgradeableVault {
    uint256 public value;

    function initialize(uint256 initialValue) external {
        value = initialValue;
    }

    function _authorizeUpgrade(address) internal {}
}
