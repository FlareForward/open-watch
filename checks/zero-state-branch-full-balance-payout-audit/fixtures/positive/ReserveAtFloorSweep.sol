// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IFloorAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract ReserveAtFloorSweep {
    IFloorAsset public immutable asset;
    uint256 public reserve;
    uint256 public reserveFloor;

    constructor(IFloorAsset asset_) { asset = asset_; }

    function release(uint256 weight, address recipient) external {
        if (reserve <= reserveFloor) {
            uint256 inventory = asset.balanceOf(address(this));
            asset.transfer(recipient, inventory);
            return;
        }
        asset.transfer(recipient, reserve * weight / 1e18);
    }
}
