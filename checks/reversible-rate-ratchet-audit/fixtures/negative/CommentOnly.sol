// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract CommentOnly {
    uint256 public marker;

    /*
    IHidden public oracle;
    uint256 public high;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;
    function sync(address user, uint256 oldValue) external {
        uint256 fresh = oracle.read();
        high = fresh > high ? fresh : high;
        credit[user] += (high - oldValue) * units[user];
    }
    */

    function noop() external {
        marker += 1;
    }
}
