// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract InlineBooleanGuard {
    error Unauthorized();

    address public owner;
    address public engine;
    uint256 public fee;

    function setFee(uint256 newFee) external {
        bool isAdmin = msg.sender == owner;
        bool ok = msg.sender == engine;
        if (!isAdmin && !ok) revert Unauthorized();
        fee = newFee;
    }
}
