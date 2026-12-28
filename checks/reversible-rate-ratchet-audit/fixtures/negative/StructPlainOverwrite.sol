// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IOverwriteObservation {
    function current() external view returns (uint256);
}

contract StructPlainOverwrite {
    struct State {
        uint256 index;
        uint256 accrued;
    }

    IOverwriteObservation public source;
    State internal st;
    mapping(address => uint256) public units;

    function settle(address user) external {
        uint256 old = st.index;
        st.index = source.current();
        st.accrued += (st.index - old) * units[user] / 1e18;
    }
}
