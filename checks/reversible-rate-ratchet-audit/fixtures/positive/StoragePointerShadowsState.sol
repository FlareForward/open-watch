// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract StoragePointerShadowsState {
    struct St { uint256 hits; uint256 base; }
    St public item;
    mapping(address => St) public st;
    mapping(address => uint256) public owed;
    mapping(address => uint256) public idx;
    function hit(address account) external { st[account].hits++; st[account].base++; }
    function unwind(address account) external { St storage item = st[account]; item.hits--; }
    function ratchet(address account) external {
        uint256 rate = st[account].hits * 1e18 / st[account].base;
        uint256 old = idx[account];
        if (rate > old) { idx[account] = rate; owed[account] += rate - old; }
    }
}
