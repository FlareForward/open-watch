// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IEmergencyAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

library EmergencyTransfer {
    function safeTransfer(IEmergencyAsset asset, address recipient, uint256 amount) internal {
        require(asset.transfer(recipient, amount), "safe transfer failed");
    }
}

contract EmergencySafeTransfer {
    using EmergencyTransfer for IEmergencyAsset;

    IEmergencyAsset public immutable asset;
    uint256 public unsettledClaims;

    constructor(IEmergencyAsset asset_) {
        asset = asset_;
    }

    function setUnsettledClaims(uint256 nextClaims) external {
        unsettledClaims = nextClaims;
    }

    function emergencyClaim(uint256 amount, address recipient) external {
        if (unsettledClaims == 0) {
            _sendEverything(recipient);
            return;
        }

        asset.safeTransfer(recipient, amount);
    }

    function _sendEverything(address recipient) internal {
        asset.safeTransfer(recipient, asset.balanceOf(address(this)));
    }
}
