// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract ParentOverwriteMappingRecord {
    struct St { uint256 hits; uint256 base; }
    mapping(address => St) public st;
    mapping(address => uint256) public owed;
    mapping(address => uint256) public idx;
    function hit(address account) external { st[account].hits++; st[account].base += 1; }
    function exit(address account) external { st[account] = St(0, 1); }
    function ratchet(address account) external {
        uint256 rate = st[account].hits * 1e18 / st[account].base;
        uint256 old = idx[account];
        if (rate > old) { idx[account] = rate; owed[account] += rate - old; }
    }
}
