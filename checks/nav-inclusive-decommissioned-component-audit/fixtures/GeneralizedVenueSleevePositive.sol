// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface VenueReceipt {
    function balanceOf(address owner) external view returns (uint256);
}

interface YieldVenue {
    function accept(uint256 units) external;
    function pricePerShare() external view returns (uint256);
}

contract GeneralizedVenueSleevePositive {
    address[] public venues;
    mapping(address => uint256) public maxIntake;

    function listVenue(address venue, uint256 initialIntake) external {
        venues.push(venue);
        maxIntake[venue] = initialIntake;
    }

    function route(address venue, uint256 units) external {
        require(units <= maxIntake[venue], "closed");
        YieldVenue(venue).accept(units);
    }

    function stopVenue(address venue) external {
        maxIntake[venue] = 0;
    }

    function sleeveValue() external view returns (uint256 total) {
        for (uint256 i = 0; i < venues.length; ++i) {
            address venue = venues[i];
            uint256 receiptBalance = VenueReceipt(venue).balanceOf(address(this));
            total += receiptBalance * YieldVenue(venue).pricePerShare() / 1e18;
        }
    }
}
