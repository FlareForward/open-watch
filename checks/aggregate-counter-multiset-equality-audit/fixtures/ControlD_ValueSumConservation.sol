// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ControlD_ValueSumConservation {
    mapping(address => uint256) public settlements;

    function settle(
        uint256[] calldata incomingAmounts,
        uint256[] calldata outgoingAmounts
    ) external {
        int256 netValue;

        for (uint256 i = 0; i < incomingAmounts.length; i++) {
            netValue += int256(incomingAmounts[i]);
        }

        for (uint256 j = 0; j < outgoingAmounts.length; j++) {
            netValue -= int256(outgoingAmounts[j]);
        }

        require(netValue == 0, "value mismatch");
        settlements[msg.sender] += 1;
    }
}
