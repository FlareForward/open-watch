// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAssetView {
    function balanceOf(address account) external view returns (uint256);
}

contract SameContractRatio {
    IAssetView public asset;
    uint256 public issued = 1e18;
    uint256 public record = 1e18;
    mapping(address => uint256) public shares;
    mapping(address => uint256) public proceeds;

    function sample() public view returns (uint256) {
        return asset.balanceOf(address(this)) * 1e18 / issued;
    }

    function distribute(address user, uint256 oldValue) external {
        record = max(sample(), record);
        uint256 change = (record - oldValue) * shares[user] / 1e18;
        proceeds[user] += change;
    }

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}
