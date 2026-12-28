// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract ParentDeleteScalarRecord {
    struct St { uint256 hits; uint256 base; }
    St public st;
    uint256 public top;
    mapping(address => uint256) public owed;
    function hit() external { st.hits++; st.base++; }
    function reset() external { delete st; }
    function ratchet() external {
        uint256 rate = st.hits * 1e18 / st.base;
        if (rate > top) { owed[msg.sender] += rate - top; top = rate; }
    }
}
