// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SenderEventModifier {
    event CallerObserved(address caller);

    address public owner;

    modifier onlyAuthorized() {
        emit CallerObserved(msg.sender);
        _;
    }

    function setOwner(address newOwner) external onlyAuthorized {
        owner = newOwner;
    }
}
