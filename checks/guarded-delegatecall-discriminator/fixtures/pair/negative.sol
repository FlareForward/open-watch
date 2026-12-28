// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ModuleExecutor {
    address public owner;
    mapping(address => bool) public allowedModule;

    constructor(address module) {
        owner = msg.sender;
        allowedModule[module] = true;
    }

    function runModule(address module, bytes calldata data) external {
        require(msg.sender == owner, "not owner");
        require(allowedModule[module], "module denied");
        (bool ok,) = module.delegatecall(data);
        require(ok, "module failed");
    }
}
