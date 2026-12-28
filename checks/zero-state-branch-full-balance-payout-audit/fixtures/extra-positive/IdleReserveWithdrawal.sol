// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IReserveAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract IdleReserveWithdrawal {
    IReserveAsset public immutable asset;
    uint256 public deployedReserve;

    constructor(IReserveAsset asset_) {
        asset = asset_;
    }

    function updateDeployedReserve(uint256 nextReserve) external {
        deployedReserve = nextReserve;
    }

    function withdraw(uint256 shareAmount, address recipient) external {
        if (deployedReserve == 0) {
            uint256 idleAssets = asset.balanceOf(address(this));
            require(asset.transfer(recipient, idleAssets), "transfer failed");
            return;
        }

        require(asset.transfer(recipient, shareAmount), "transfer failed");
    }
}
