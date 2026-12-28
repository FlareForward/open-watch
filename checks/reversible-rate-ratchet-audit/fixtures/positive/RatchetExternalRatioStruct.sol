// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetRatioVault {
    function totalAssets() external view returns (uint256);
    function totalSupply() external view returns (uint256);
}

contract RatchetExternalRatioStruct {
    struct State { uint256 peak; uint256 paid; }
    IRatchetRatioVault public ext;
    State internal st;

    function settle(uint256 sh) external {
        uint256 o = st.peak;
        uint256 r = ext.totalAssets() * 1e18 / ext.totalSupply();
        if (r > o) {
            st.peak = r;
            st.paid += sh * (r - o) / 1e18;
        }
    }
}
