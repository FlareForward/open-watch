// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IViewProbe { function sample() external view returns (uint256); }

contract ExternalMaxViewLocal {
    IViewProbe public probe;
    uint256 public checkpoint;

    function choose(uint256 left, uint256 right) internal pure returns (uint256) {
        return left > right ? left : right;
    }

    function preview() external view returns (uint256) {
        uint256 supplied = probe.sample();
        uint256 selected = choose(supplied, checkpoint);
        return selected;
    }
}
