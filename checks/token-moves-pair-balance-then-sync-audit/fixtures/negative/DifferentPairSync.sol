// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IDifferentPair { function sync() external; }

contract DifferentPairSync {
    mapping(address => uint256) public balances;
    address public immutable sourceVenue;
    address public immutable refreshedVenue;
    address public immutable treasury;

    constructor(address sourceVenue_, address refreshedVenue_, address treasury_) {
        sourceVenue = sourceVenue_;
        refreshedVenue = refreshedVenue_;
        treasury = treasury_;
    }

    function maintain(uint256 amount) external {
        balances[sourceVenue] -= amount;
        balances[treasury] += amount;
        IDifferentPair(refreshedVenue).sync();
    }
}
