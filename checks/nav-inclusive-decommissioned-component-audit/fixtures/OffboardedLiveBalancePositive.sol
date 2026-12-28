// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface LiveAssetA {
    function balanceOf(address holder) external view returns (uint256);
}

interface ComponentA {
    function enter(uint256 assets) external;
    function convertToAssets(uint256 shares) external view returns (uint256);
}

contract OffboardedLiveBalancePositive {
    LiveAssetA public asset;
    address[] public components;
    mapping(address => uint256) public intakeLimit;

    function addComponent(address component, uint256 limit) external {
        components.push(component);
        intakeLimit[component] = limit;
    }

    function sendIn(address component, uint256 assets) external {
        require(assets <= intakeLimit[component], "blocked");
        ComponentA(component).enter(assets);
    }

    function decommission(address component) external {
        intakeLimit[component] = 0;
    }

    function totalAssets() public view returns (uint256 total) {
        for (uint256 i = 0; i < components.length; i++) {
            address component = components[i];
            uint256 heldShares = asset.balanceOf(component);
            total += ComponentA(component).convertToAssets(heldShares);
        }
    }
}
