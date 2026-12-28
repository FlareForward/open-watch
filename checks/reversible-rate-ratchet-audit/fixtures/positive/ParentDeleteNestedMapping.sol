// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract ParentDeleteNestedMapping {
    struct UserInfo { uint256 amount; uint256 shares; }
    mapping(uint256 => mapping(address => UserInfo)) public userInfo;
    mapping(address => uint256) public owed;
    mapping(address => uint256) public idx;
    function deposit(uint256 pid, uint256 amt) external {
        UserInfo storage user = userInfo[pid][msg.sender];
        user.amount += amt;
        user.shares += 1;
    }
    function emergencyWithdraw(uint256 pid) external { delete userInfo[pid][msg.sender]; }
    function ratchet(uint256 pid, address account) external {
        uint256 rate = userInfo[pid][account].amount * 1e18 / userInfo[pid][account].shares;
        uint256 old = idx[account];
        if (rate > old) { idx[account] = rate; owed[account] += rate - old; }
    }
}
