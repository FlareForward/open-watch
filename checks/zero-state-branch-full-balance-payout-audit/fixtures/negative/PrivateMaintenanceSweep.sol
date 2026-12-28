// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IMaintenanceAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract PrivateMaintenanceSweep {
    IMaintenanceAsset public immutable asset;
    uint256 public mode;

    constructor(IMaintenanceAsset asset_) { asset = asset_; }

    function _maintain(address recipient) private {
        if (mode == 0) {
            asset.transfer(recipient, asset.balanceOf(address(this)));
        }
    }
}
