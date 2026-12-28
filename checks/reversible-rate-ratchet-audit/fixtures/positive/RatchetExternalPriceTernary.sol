// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetPrice { function pricePerShare() external view returns (uint256); }

contract RatchetExternalPriceTernary {
    IRatchetPrice public ext;
    uint256 public bestSeen = 1e18;
    uint256 public interest;

    function settle(uint256 notional) external {
        uint256 b = bestSeen;
        uint256 r = ext.pricePerShare();
        bestSeen = (r > b) ? r : b;
        interest += notional * (bestSeen - b) / b;
    }
}
