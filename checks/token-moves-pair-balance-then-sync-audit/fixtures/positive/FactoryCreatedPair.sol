// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IFactory { function createPair(address asset0, address asset1) external returns (address); }
interface ICreatedPair { function sync() external; }

contract FactoryCreatedPair {
    mapping(address => uint256) public shares;
    address public createdMarket;
    address public reserveWallet;

    constructor(IFactory factory, address asset, address quote, address reserveWallet_) {
        createdMarket = factory.createPair(asset, quote);
        reserveWallet = reserveWallet_;
    }

    function rollEpoch(uint256 amount) external {
        shares[createdMarket] -= amount;
        shares[reserveWallet] += amount;
        ICreatedPair(createdMarket).sync();
    }
}
