// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract ParentWriteSiblingRecord {
    struct St { uint256 hits; uint256 base; }
    St public st;
    mapping(address => St) public stale;
    mapping(address => uint256) public owed;
    mapping(address => uint256) public idx;
    function hit(address account) external { stale[account].hits++; stale[account].base++; }
    function resetSibling() external { delete st; }
    function ratchet(address account) external {
        uint256 rate = stale[account].hits * 1e18 / stale[account].base;
        uint256 old = idx[account];
        if (rate > old) { idx[account] = rate; owed[account] += rate - old; }
    }
}
