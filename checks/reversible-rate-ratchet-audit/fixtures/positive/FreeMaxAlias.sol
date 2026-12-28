// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IObservationE {
    function value() external view returns (uint256);
}

contract FreeMaxAlias {
    IObservationE public meter;
    uint256 public anchor = 1e18;
    mapping(address => uint256) public principal;
    mapping(address => uint256) public payableAmount;

    function update(address user, uint256 oldAnchor) external {
        uint256 fresh = meter.value();
        anchor = max(fresh, anchor);
        uint256 delta = anchor - oldAnchor;
        uint256 payment = delta * principal[user] / 1e18;
        payableAmount[user] += payment;
    }

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}
