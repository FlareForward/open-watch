// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract InternalRatioMappingAlias {
    uint256 public assets = 2e18;
    uint256 public shares = 1e18;
    mapping(address => uint256) public marker;
    mapping(address => uint256) public accrued;

    function preview() public view returns (uint256) {
        return assets * 1e18 / shares;
    }

    function settle(address user) external {
        uint256 oldReference = marker[user];
        uint256 live = preview();
        marker[user] = oldReference >= live ? oldReference : live;
        accrued[user] += marker[user] - oldReference;
    }
}
