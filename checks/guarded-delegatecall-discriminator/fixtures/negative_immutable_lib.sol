// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract FixedLibraryDispatch {
    address public immutable libraryTarget;

    constructor(address initialLibrary) {
        libraryTarget = initialLibrary;
    }

    function run(bytes calldata payload) external returns (bytes memory) {
        (bool ok, bytes memory result) = libraryTarget.delegatecall(payload);
        require(ok, "delegatecall failed");
        return result;
    }
}
