// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IDepthObservation {
    function read(address asset) external view returns (uint256);
}

contract DepthBoundedCapacity {
    IDepthObservation public observation;
    mapping(address => uint256) public ratios;
    mapping(address => uint256) public ceilings;

    function capacity(address asset, uint256 units) external view returns (uint256) {
        uint256 current = observation.read(asset);
        uint256 raw = units * current / 1e18 * ratios[asset] / 1e18;
        uint256 bound = ceilings[asset];
        if (raw > bound) return bound;
        return raw;
    }
}
