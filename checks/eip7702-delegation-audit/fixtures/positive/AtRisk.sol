// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract DelegatedWallet {
    address public owner;

    function onlyDirectCaller() external view returns (bool) {
        require(tx.origin == msg.sender, "contract caller");
        return true;
    }

    function initialize(address newOwner) external {
        owner = newOwner;
    }
}
