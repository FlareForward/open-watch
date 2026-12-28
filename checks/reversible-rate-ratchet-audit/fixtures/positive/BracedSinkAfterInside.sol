// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IInsideObservation {
    function current() external view returns (uint256);
}

contract BracedSinkAfterInside {
    IInsideObservation public observer;
    uint256 public high = 1e18;
    mapping(address => uint256) public stake;
    mapping(address => uint256) public earned;

    function update(address user) external {
        uint256 old = high;
        uint256 r = observer.current();
        if (r > high) {
            high = r;
            earned[user] += (high - old) * stake[user] / 1e18;
        }
    }
}
