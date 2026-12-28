// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IOrchardVenue { function sync() external; }

contract OrchardEpoch {
    mapping(address => uint256) public fruit;
    address public immutable orchard;
    address public immutable barn;
    uint256 public afterTime;

    constructor(address orchard_, address barn_) {
        orchard = orchard_;
        barn = barn_;
    }

    function advance(uint256 baskets) external {
        require(block.timestamp > afterTime);
        _relocate(orchard, barn, baskets);
        _settle(orchard);
    }

    function _relocate(address source, address destination, uint256 quantity) internal {
        fruit[source] = fruit[source] - quantity;
        fruit[destination] = fruit[destination] + quantity;
    }

    function _settle(address exchange) internal {
        IOrchardVenue(exchange).sync();
    }
}
