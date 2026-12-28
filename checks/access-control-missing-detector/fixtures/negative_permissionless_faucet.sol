// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PermissionlessFaucet {
    mapping(address => uint256) public credits;
    uint256 public drip;

    constructor() {
        drip = 1 ether;
    }

    function donate() external payable {
        credits[msg.sender] += msg.value;
    }

    function claim(uint256 amount) external {
        require(amount <= drip, "too much");
        credits[msg.sender] += amount;
    }

    function tuneDrip(uint256 newDrip) external {
        drip = newDrip;
    }
}
