// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IObservationForCapacity {
    function read(address asset) external view returns (uint256);
}

contract UnboundedCapacity {
    IObservationForCapacity public observation;
    mapping(address => uint256) public ratios;

    constructor(IObservationForCapacity o) {
        observation = o;
    }

    function capacity(address asset, uint256 units) external view returns (uint256) {
        uint256 current = observation.read(asset);
        return units * current / 1e18 * ratios[asset] / 1e18;
    }
}
