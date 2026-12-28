// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library ExtensionChoice {
    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}

interface IReciprocalObservation {
    function exchangeRate() external view returns (uint256);
}

contract ExtensionReciprocalDelta {
    using ExtensionChoice for uint256;

    IReciprocalObservation public source;
    uint256 public idx = 1e18;
    mapping(address => uint256) public balance;
    mapping(address => uint256) public owed;

    function accrue(address user, uint256 prev) external {
        uint256 r = source.exchangeRate();
        idx = r.max(idx);
        uint256 bal = balance[user];
        uint256 amount = bal * 1e18 / prev - bal * 1e18 / idx;
        owed[user] += amount;
    }
}
