// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IEmergencyAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract EmergencyFullBalance {
    IEmergencyAsset public immutable asset;
    uint256 public safetyBuffer;

    constructor(IEmergencyAsset asset_) { asset = asset_; }

    function emergency(uint256 requestedAmount, address recipient) external {
        if (safetyBuffer == 0) {
            asset.transfer(recipient, asset.balanceOf(address(this)));
            return;
        }
        asset.transfer(recipient, requestedAmount);
    }
}
