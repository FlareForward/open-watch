// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract OracleRouteConfig {
    bytes32 public priceFeedId;

    function setPriceFeed(bytes32 nextFeedId) external {
        require(nextFeedId != bytes32(0), "zero feed");
        priceFeedId = nextFeedId;
    }
}
