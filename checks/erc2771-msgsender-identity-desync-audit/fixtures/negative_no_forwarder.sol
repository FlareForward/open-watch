// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PlainVault {
    mapping(address => uint256) public balances;
    address public keeper;

    event Deposited(address indexed actor, uint256 amount);

    constructor(address initialKeeper) {
        keeper = initialKeeper;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external {
        require(msg.sender == keeper || balances[msg.sender] >= amount, "not authorized");
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
