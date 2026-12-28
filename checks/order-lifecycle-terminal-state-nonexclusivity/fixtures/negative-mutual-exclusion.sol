// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NegativeMutualExclusion {
    enum Status {
        None,
        Active,
        Settled,
        Cancelled
    }

    struct Order {
        address seller;
        address buyer;
        Status status;
        uint256 escrow;
    }

    mapping(uint256 => Order) internal orders;

    function completeAuction(uint256 id) external {
        Order storage o = orders[id];
        require(o.status == Status.Active, "not active");
        o.status = Status.Settled;

        (bool ok,) = payable(o.seller).call{value: o.escrow}("");
        require(ok, "seller payout failed");
    }

    function delist(uint256 id) external {
        Order storage o = orders[id];
        require(o.status == Status.Active, "not active");
        o.status = Status.Cancelled;

        (bool ok,) = payable(o.buyer).call{value: o.escrow}("");
        require(ok, "buyer refund failed");
    }
}
