// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract RatchetZeroWriterRatioGuard {
    uint256 public assets;
    uint256 public shares;
    uint256 public highWater;
    mapping(address => uint256) public yieldOwed;

    function rate() public view returns (uint256) { return assets * 1e18 / shares; }

    function settle(address u, uint256 sh) external {
        uint256 r = rate();
        uint256 hw = highWater;
        if (r > hw) { highWater = r; }
        yieldOwed[u] += sh * (highWater - hw) / 1e18;
    }
}
