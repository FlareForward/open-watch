// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

contract Safe {
    uint256 private persistentGuard;
    uint256 transient private transientGuard;

    function clearBoth() external {
        delete transientGuard;
        delete persistentGuard;
    }
}

