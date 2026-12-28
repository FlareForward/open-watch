// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

/// A view enumeration over a growable array is an off-chain read, not a protocol halt.
contract ViewEnumeration {
    address[] private holders;

    function join() external {
        holders.push(msg.sender);
    }

    function everyone() external view returns (address[] memory out) {
        out = new address[](holders.length);
        for (uint256 i = 0; i < holders.length; i++) {
            out[i] = holders[i];
        }
    }
}
