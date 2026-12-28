// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library NumericChoice {
    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}

interface IObservationB {
    function read(uint256 amount) external view returns (uint256);
}

contract MathMaxDirect {
    IObservationB public source;
    uint256 public peak = 1e18;
    mapping(address => uint256) public weight;
    mapping(address => uint256) public credit;

    function harvest(address user, uint256 prior) external {
        uint256 fresh = source.read(1e18);
        peak = NumericChoice.max(fresh, peak);
        uint256 reward = (peak - prior) * weight[user] / 1e18;
        credit[user] += reward;
    }
}
