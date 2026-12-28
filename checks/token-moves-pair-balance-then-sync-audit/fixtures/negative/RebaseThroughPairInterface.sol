// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRebasePair {
    function burn(address recipient) external returns (uint256, uint256);
    function sync() external;
}

contract RebaseThroughPairInterface {
    IRebasePair public immutable market;

    constructor(IRebasePair market_) { market = market_; }

    function updateReserves(address recipient) external {
        market.burn(recipient);
        market.sync();
    }
}
