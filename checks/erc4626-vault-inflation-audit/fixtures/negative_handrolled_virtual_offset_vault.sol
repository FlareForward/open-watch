// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface HandRolledAsset {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract HandRolledVirtualOffsetPool {
    HandRolledAsset public immutable token;
    uint256 public issuedUnits;
    mapping(address => uint256) public units;

    constructor(HandRolledAsset token_) {
        token = token_;
    }

    function join(uint256 quantity) external returns (uint256 unitsOut) {
        uint256 issued = issuedUnits;
        uint256 backing = token.balanceOf(address(this));
        unitsOut = quantity * (issued + 1_000_000) / (backing + 1);
        require(unitsOut > 0, "zero units");
        require(token.transferFrom(msg.sender, address(this), quantity), "transfer failed");
        units[msg.sender] += unitsOut;
        issuedUnits = issued + unitsOut;
    }
}
