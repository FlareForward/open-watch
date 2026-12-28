// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PositiveGeneralizedOrderBook {
    struct Order {
        address maker;
        address bidder;
        bool active;
        uint256 escrow;
    }

    mapping(uint256 => Order) internal orders;

    function fulfillOrder(uint256 key) external {
        Order storage ord = orders[key];
        require(ord.active, "inactive");
        uint256 due = ord.escrow;
        address maker = ord.maker;

        (bool ok,) = payable(maker).call{value: due}("");
        require(ok, "fulfill failed");
    }

    function withdrawBid(uint256 key) external {
        Order storage ord = orders[key];
        require(ord.active, "inactive");
        uint256 due = ord.escrow;

        (bool ok,) = payable(ord.bidder).call{value: due}("");
        require(ok, "withdraw failed");
    }
}
