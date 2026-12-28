// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MonotoneRatio {
    uint256 public numerator = 1e18;
    uint256 public denominator = 1e18;
    uint256 public checkpoint = 1e18;
    uint256 public units;
    uint256 public credit;

    function append(uint256 top, uint256 bottom) external {
        numerator += top;
        denominator += bottom;
    }

    function quotation() public view returns (uint256) {
        return numerator * 1e18 / denominator;
    }

    function settle(uint256 oldValue) external {
        uint256 observed = quotation();
        checkpoint = observed > checkpoint ? observed : checkpoint;
        credit += (checkpoint - oldValue) * units;
    }
}
