// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract CodeLengthValueTransfer {
    function pay(address payable recipient) external payable {
        require(recipient.code.length == 0, "recipient must be an EOA");
        recipient.transfer(msg.value);
    }
}
