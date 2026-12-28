// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

contract AtRisk {
    uint256 private persistentGuard;
    uint256 transient private transientGuard;

    function clearBoth() external {
        delete transientGuard;
        delete persistentGuard;
    }
}

