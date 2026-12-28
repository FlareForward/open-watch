// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NegativeAdminFeeSweep {
    address public owner;
    uint256 public protocolFees;

    modifier onlyOwner() {
        require(msg.sender == owner, "owner");
        _;
    }

    function sweepFees(address payable to) external onlyOwner {
        uint256 amount = protocolFees;
        protocolFees = 0;

        (bool ok,) = to.call{value: amount}("");
        require(ok, "sweep failed");
    }
}
