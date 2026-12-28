// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IInfluencedMarket { function sync() external; }

contract InfluencedExecutor {
    mapping(address => uint256) public inventory;
    address public immutable exchange;
    address public immutable warehouse;
    address public executor;

    constructor(address exchange_, address warehouse_) {
        exchange = exchange_;
        warehouse = warehouse_;
    }

    modifier onlyExecutor() {
        require(msg.sender == executor);
        _;
    }

    function selectExecutor(address candidate) external {
        executor = candidate;
    }

    function cycle(uint256 quantity) external onlyExecutor {
        inventory[exchange] -= quantity;
        inventory[warehouse] += quantity;
        IInfluencedMarket(exchange).sync();
    }
}
