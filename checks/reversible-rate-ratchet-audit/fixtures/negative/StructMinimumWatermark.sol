// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IMinimumObservation {
    function current() external view returns (uint256);
}

contract StructMinimumWatermark {
    struct State {
        uint256 floor;
        uint256 accrued;
    }

    IMinimumObservation public source;
    State internal st;
    mapping(address => uint256) public units;

    function settle(address user, uint256 old) external {
        uint256 r = source.current();
        st.floor = r < st.floor ? r : st.floor;
        st.accrued += (old - st.floor) * units[user] / 1e18;
    }
}
