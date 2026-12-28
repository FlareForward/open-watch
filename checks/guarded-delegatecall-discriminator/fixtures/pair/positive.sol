// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ModuleExecutor {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function runModule(address module, bytes calldata data) external {
        require(msg.sender == owner, "not owner");
        (bool ok,) = module.delegatecall(data);
        require(ok, "module failed");
    }
}
