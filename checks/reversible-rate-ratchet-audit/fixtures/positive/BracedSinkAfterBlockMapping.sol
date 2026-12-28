// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAssetObservation {
    function read(address asset) external view returns (uint256);
}

contract BracedSinkAfterBlockMapping {
    IAssetObservation public lens;
    mapping(address => uint256) public peak;
    mapping(address => uint256) public units;
    mapping(address => uint256) public pending;

    function accrue(address asset, address user) external {
        uint256 old = peak[asset];
        uint256 r = lens.read(asset);
        if (r > peak[asset]) {
            peak[asset] = r;
        }
        pending[user] += (peak[asset] - old) * units[user] / 1e18;
    }
}
