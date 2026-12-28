// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

/// Permissionless registration grows an array that a privileged sweep must walk in full.
contract UnboundedRewardSweep {
    address[] private participants;
    mapping(address => uint256) public owed;
    address public keeper;

    function register() external {
        participants.push(msg.sender);
    }

    /// VULNERABLE: `participants.length` is attacker-controlled and there is no chunking.
    function sweepAll() external {
        require(msg.sender == keeper, "only keeper");
        for (uint256 i = 0; i < participants.length; i++) {
            owed[participants[i]] = 0;
        }
    }
}
