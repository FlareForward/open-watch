// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ObservedSleeve {
    function deposit(uint256 assets) external;
    function currentValuation() external view returns (uint256);
}

contract ExternalValueNotAccumulatedNegative {
    event SleeveObserved(address indexed sleeve, uint256 value);

    address[] public sleeves;
    mapping(address => uint256) public inflowLimit;
    mapping(address => uint256) public recordedPrincipal;

    function addSleeve(address sleeve, uint256 limit) external {
        require(limit > 0, "limit");
        sleeves.push(sleeve);
        inflowLimit[sleeve] = limit;
    }

    function allocate(address sleeve, uint256 assets) external {
        require(assets <= inflowLimit[sleeve], "closed");
        recordedPrincipal[sleeve] += assets;
        ObservedSleeve(sleeve).deposit(assets);
    }

    function closeSleeve(address sleeve) external {
        inflowLimit[sleeve] = 0;
    }

    function snapshotTotal() external returns (uint256 total) {
        for (uint256 i = 0; i < sleeves.length; i++) {
            address sleeve = sleeves[i];
            uint256 observed = ObservedSleeve(sleeve).currentValuation();
            require(observed <= type(uint256).max, "observed");
            emit SleeveObserved(sleeve, observed);
            total += recordedPrincipal[sleeve];
        }
    }
}
