// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IObservationA {
    function quote() external view returns (uint256);
}

contract ExternalTernaryAccrual {
    IObservationA public feed;
    uint256 public ceiling = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public claims;

    function sync() internal returns (uint256 current) {
        uint256 observed = feed.quote();
        current = observed > ceiling ? observed : ceiling;
        ceiling = current;
    }

    function settle(address user, uint256 previous) external {
        uint256 current = sync();
        uint256 gain = units[user] * current / 1e18 - units[user] * previous / 1e18;
        claims[user] += gain;
    }
}
