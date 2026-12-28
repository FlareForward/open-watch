// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISyncOnlyPair { function sync() external; }

contract SyncWithoutDebit {
    address public immutable market;

    constructor(address market_) { market = market_; }

    function refresh() external {
        ISyncOnlyPair(market).sync();
    }
}
