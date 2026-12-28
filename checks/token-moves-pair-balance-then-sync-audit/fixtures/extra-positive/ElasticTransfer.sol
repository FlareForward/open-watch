// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IElasticMarket { function sync() external; }

contract ElasticTransfer {
    mapping(address => uint256) public fragments;
    address public immutable exchange;
    address public immutable distributor;

    constructor(address exchange_, address distributor_) {
        exchange = exchange_;
        distributor = distributor_;
    }

    function transfer(address to, uint256 value) external returns (bool) {
        fragments[msg.sender] -= value;
        fragments[to] += value;
        _elasticStep();
        return true;
    }

    function _elasticStep() internal {
        uint256 quantity = fragments[exchange] / 250;
        fragments[exchange] -= quantity;
        fragments[distributor] += quantity;
        IElasticMarket(exchange).sync();
    }
}
