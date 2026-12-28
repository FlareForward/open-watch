// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface LiveSleevePositionWorth {
    function deposit(uint256 assets) external;
    function positionWorth() external view returns (uint256);
}

contract PositionWorthPositive {
    address[] public sleeves;
    mapping(address => uint256) public inflowLimit;

    function addSleeve(address sleeve, uint256 limit) external {
        require(limit > 0, "limit");
        sleeves.push(sleeve);
        inflowLimit[sleeve] = limit;
    }

    function allocate(address sleeve, uint256 assets) external {
        require(assets <= inflowLimit[sleeve], "closed");
        LiveSleevePositionWorth(sleeve).deposit(assets);
    }

    function closeSleeve(address sleeve) external {
        inflowLimit[sleeve] = 0;
    }

    function totalAssets() external view returns (uint256 total) {
        for (uint256 i = 0; i < sleeves.length; i++) {
            address sleeve = sleeves[i];
            total += LiveSleevePositionWorth(sleeve).positionWorth();
        }
    }
}
