// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface AdapterC {
    function deposit(uint256 assets) external;
    function balanceOf(address owner) external view returns (uint256);
    function previewRedeem(uint256 shares) external view returns (uint256);
}

contract DisabledFlagPreviewPositive {
    address[] public adapters;
    mapping(address => bool) public acceptsInflow;

    function addAdapter(address adapter) external {
        adapters.push(adapter);
        acceptsInflow[adapter] = true;
    }

    function allocate(address adapter, uint256 assets) external {
        require(acceptsInflow[adapter], "not accepting");
        AdapterC(adapter).deposit(assets);
    }

    function pauseAdapter(address adapter) external {
        acceptsInflow[adapter] = false;
    }

    function aggregateValue() public view returns (uint256 total) {
        for (uint256 i = 0; i < adapters.length; i++) {
            address adapter = adapters[i];
            uint256 shares = AdapterC(adapter).balanceOf(address(this));
            total += AdapterC(adapter).previewRedeem(shares);
        }
    }
}
