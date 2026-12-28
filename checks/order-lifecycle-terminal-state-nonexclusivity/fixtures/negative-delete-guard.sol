// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NegativeDeleteGuard {
    struct Order {
        address seller;
        address bidder;
        uint256 escrow;
    }

    mapping(uint256 => Order) internal orders;

    function fulfillOrder(uint256 id) external {
        Order storage o = orders[id];
        require(o.seller != address(0), "missing");
        uint256 amount = o.escrow;
        address seller = o.seller;
        delete orders[id];

        (bool ok,) = payable(seller).call{value: amount}("");
        require(ok, "seller payout failed");
    }

    function withdrawBid(uint256 id) external {
        Order storage o = orders[id];
        require(o.seller != address(0), "missing");
        uint256 amount = o.escrow;
        address bidder = o.bidder;
        delete orders[id];

        (bool ok,) = payable(bidder).call{value: amount}("");
        require(ok, "bidder refund failed");
    }
}
