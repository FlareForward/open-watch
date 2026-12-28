// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface GeneralizedAsset {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract GeneralizedUnmitigatedPool {
    GeneralizedAsset public immutable token;
    mapping(address => uint256) public units;
    uint256 public issuedUnits;
    uint256 public reserveBook;

    constructor(GeneralizedAsset token_) {
        token = token_;
    }

    function enter(uint256 quantity, address account) external returns (uint256 unitsOut) {
        uint256 issued = issuedUnits;
        uint256 backing = reserveBook;
        if (backing == 0) {
            backing = token.balanceOf(address(this));
        }
        if (issued == 0) {
            unitsOut = quantity;
        } else {
            unitsOut = quantity * issued / backing;
        }
        token.transferFrom(msg.sender, address(this), quantity);
        units[account] = units[account] + unitsOut;
        issuedUnits = issuedUnits + unitsOut;
        reserveBook = reserveBook + quantity;
    }
}
