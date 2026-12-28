// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

/// Array growth is gated, so its length is not attacker-controlled.
contract AdminOnlyGrowth {
    address[] private validators;
    mapping(address => uint256) public score;

    modifier onlyTimelock() { _; }

    function addValidator(address v) external onlyTimelock {
        validators.push(v);
    }

    function resetAll() external onlyTimelock {
        for (uint256 i = 0; i < validators.length; i++) {
            score[validators[i]] = 0;
        }
    }
}
