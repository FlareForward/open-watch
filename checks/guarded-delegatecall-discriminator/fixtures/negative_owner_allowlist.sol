// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SafeDispatch {
    address private governor;
    mapping(address => bool) private enabled;

    function execute(address module, bytes calldata payload) external returns (bytes memory) {
        require(msg.sender == governor, "not governor");
        require(enabled[module], "module disabled");
        (bool ok, bytes memory result) = module.delegatecall(payload);
        require(ok, "delegatecall failed");
        return result;
    }
}
