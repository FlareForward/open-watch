// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract GovernanceFeeConfig {
    error NotGovernance();

    address public governance;
    uint256 public feeBps;

    modifier governed() {
        if (msg.sender != governance) revert NotGovernance();
        _;
    }

    constructor() {
        governance = msg.sender;
    }

    function replaceGovernance(address nextGovernance) external governed {
        governance = nextGovernance;
    }

    function setFeeBps(uint256 nextFeeBps) external {
        feeBps = nextFeeBps;
    }
}
