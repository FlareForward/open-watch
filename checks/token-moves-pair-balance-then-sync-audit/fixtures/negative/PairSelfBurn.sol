// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISelfPair { function sync() external; }

contract PairSelfBurn {
    mapping(address => uint256) public balances;
    address public immutable pair;
    address public immutable sink;

    constructor(address pair_, address sink_) {
        pair = pair_;
        sink = sink_;
    }

    function settlePairBurn(uint256 amount) external {
        require(msg.sender == pair, "pair only");
        balances[pair] -= amount;
        balances[sink] += amount;
        ISelfPair(pair).sync();
    }
}
