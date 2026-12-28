// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

/// Fixed-size storage: iteration count cannot grow at all.
contract FixedSizeLoop {
    uint256[5] private slots;
    address[] private log;

    function record() external {
        log.push(msg.sender);
    }

    function clear() external {
        for (uint256 i = 0; i < 5; i++) {
            slots[i] = 0;
        }
    }
}
