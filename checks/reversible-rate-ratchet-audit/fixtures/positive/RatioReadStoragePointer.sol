// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract RatioReadStoragePointer {
    struct St { uint256 hits; uint256 base; }
    mapping(address => St) public st;
    mapping(address => uint256) public owed;
    mapping(address => uint256) public idx;
    function hit(address account) external { st[account].hits++; st[account].base++; }
    function unwind(address account) external { st[account].hits--; }
    function ratchet(address account) external {
        St storage item = st[account];
        uint256 rate = item.hits * 1e18 / item.base;
        uint256 old = idx[account];
        if (rate > old) { idx[account] = rate; owed[account] += rate - old; }
    }
}
