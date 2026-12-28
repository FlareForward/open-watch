// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
interface I4626 { function convertToAssets(uint256) external view returns (uint256); }
contract P17 {
    address public vault; uint256 public idx; uint256 public owed; uint256 public bal;
    function poke() external {
        uint256 old = idx;
        uint256 r = I4626(vault).convertToAssets(1e18);
        if (r > idx) idx = r;
        owed += bal * (idx - old) / 1e18;
    }
}
