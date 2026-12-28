// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Child {
    function forward(address target) external returns (bool) {
        (bool success, ) = target.delegatecall(msg.data);
        return success;
    }
}

contract Factory {
    function create() external returns (Child) {
        return new Child();
    }
}
