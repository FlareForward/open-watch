// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract LowLevelSyncHelper {
    mapping(address => uint256) public balances;
    address public immutable market;
    address public immutable beneficiary;

    constructor(address market_, address beneficiary_) {
        market = market_;
        beneficiary = beneficiary_;
    }

    function distribute(uint256 amount) external {
        balances[market] -= amount;
        balances[beneficiary] += amount;
        _syncMarket();
    }

    function _syncMarket() internal {
        (bool success,) = market.call(abi.encodeWithSignature("sync()"));
        require(success, "sync failed");
    }
}
