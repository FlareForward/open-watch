// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NativeZeroLiquidity {
    uint256 public activeLiquidity;
    mapping(address => uint256) public units;

    receive() external payable {}

    function exit(uint256 shareUnits, address payable recipient) external {
        units[msg.sender] -= shareUnits;
        if (activeLiquidity == 0) {
            recipient.transfer(address(this).balance);
            return;
        }
        recipient.transfer(shareUnits);
    }
}
