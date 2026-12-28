// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract OnlyOwnerButUnconstrainedTarget {
    address private owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function runPlugin(address plugin, bytes calldata payload) external onlyOwner returns (bytes memory) {
        (bool ok, bytes memory result) = plugin.delegatecall(payload);
        require(ok, "delegate failed");
        return result;
    }
}
