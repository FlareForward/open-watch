// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SameContractStateRatio {
    uint256 public assets = 2e18;
    uint256 public shares = 1e18;
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function reconfigure(uint256 nextAssets, uint256 nextShares) external {
        assets = nextAssets;
        shares = nextShares;
    }

    function quotation() internal view returns (uint256) {
        return assets * 1e18 / shares;
    }

    function settle(address user, uint256 oldValue) external {
        uint256 observed = quotation();
        checkpoint = observed > checkpoint ? observed : checkpoint;
        credit[user] += (checkpoint - oldValue) * units[user] / 1e18;
    }
}
