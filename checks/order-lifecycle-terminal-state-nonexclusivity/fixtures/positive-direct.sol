// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PositiveDirectAuction {
    struct Listing {
        address seller;
        address bidder;
        uint256 tokenId;
        uint256 highestBid;
    }

    mapping(uint256 => Listing) public listings;

    function completeAuction(uint256 listingId) external {
        Listing storage listing = listings[listingId];
        require(listing.seller != address(0), "missing listing");

        (bool paidSeller,) = payable(listing.seller).call{value: listing.highestBid}("");
        require(paidSeller, "seller payout failed");
    }

    function delist(uint256 listingId) external {
        Listing storage listing = listings[listingId];
        require(listing.seller != address(0), "missing listing");

        (bool refundedBidder,) = payable(listing.bidder).call{value: listing.highestBid}("");
        require(refundedBidder, "bidder refund failed");
    }
}
