// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract RatioLocalViewNoStore {
    uint256 public assets = 2e18;
    uint256 public shares = 1e18;
    uint256 public checkpoint = 1e18;

    function quotation() internal view returns (uint256) {
        return assets * 1e18 / shares;
    }

    function preview() external view returns (uint256) {
        uint256 supplied = quotation();
        uint256 selected = supplied > checkpoint ? supplied : checkpoint;
        return selected;
    }
}
