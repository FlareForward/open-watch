// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IEventObservation {
    function read() external view returns (uint256);
}

contract EventOnlyRate {
    IEventObservation public source;
    uint256 public high = 1e18;

    event Observed(uint256 delta);

    function sample() external {
        uint256 old = high;
        uint256 r = source.read();
        high = r > high ? r : high;
        emit Observed(high - old);
    }
}
