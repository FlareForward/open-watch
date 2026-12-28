// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IStructObservation {
    function quote() external view returns (uint256);
}

contract ParenthesizedStructTernary {
    struct Totals {
        uint256 peak;
        uint256 accrued;
    }

    IStructObservation public oracle;
    Totals internal st;
    mapping(address => uint256) public shares;

    function settle(address user) external {
        uint256 old = st.peak;
        uint256 r = oracle.quote();
        st.peak = (r > st.peak) ? r : st.peak;
        st.accrued += shares[user] * st.peak / 1e18 - shares[user] * old / 1e18;
    }
}
