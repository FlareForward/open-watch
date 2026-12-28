// SPDX-License-Identifier: MIT
pragma solidity 0.8.27;

contract SafeBeforeAffectedRange {
    string public constant BUILD_PIPELINE = "--via-ir";
    uint256 private persistentGuard;
    uint256 transient private transientGuard;

    function clearBoth() external {
        delete transientGuard;
        delete persistentGuard;
    }
}
