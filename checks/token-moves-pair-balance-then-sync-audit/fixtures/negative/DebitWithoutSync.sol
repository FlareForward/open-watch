// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract DebitWithoutSync {
    mapping(address => uint256) public balances;
    address public immutable market;
    address public immutable treasury;

    constructor(address market_, address treasury_) {
        market = market_;
        treasury = treasury_;
    }

    function collect(uint256 amount) external {
        balances[market] -= amount;
        balances[treasury] += amount;
    }
}
