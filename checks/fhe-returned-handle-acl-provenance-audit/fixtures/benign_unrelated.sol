// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Ordinary Solidity with no FHE / ERC-7984 / confidential-handle involvement
// at all. Negative control for the detector's baseline behavior on code
// that has nothing to do with the vulnerability class.

contract SimpleCounter {
    uint256 public count;

    function increment() public {
        count += 1;
    }

    function reset() public {
        count = 0;
    }
}
