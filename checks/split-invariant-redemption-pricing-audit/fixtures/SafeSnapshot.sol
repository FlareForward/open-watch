// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Clean control: a redemption priced at a SINGLE marginal price snapshotted
/// once up-front, for the whole requested amount. No post-mutation re-read, no
/// endpoint average. Splitting the call cannot change the total payout, so this
/// must be SILENT.
contract SafeSnapshot {
    uint256 public totalAssets;   // reserve (V)
    uint256 public totalShares;   // supply (V)
    mapping(address => uint256) public balanceOf;

    function redeem(uint256 shares) external returns (uint256 assetsOut) {
        // Single price snapshot, taken once, for the entire requested amount.
        uint256 price = (totalAssets * 1e18) / totalShares;

        assetsOut = (shares * price) / 1e18;

        // Mutate reserve/supply AFTER the price was fixed.
        totalShares = totalShares - shares;
        totalAssets = totalAssets - assetsOut;
        balanceOf[msg.sender] -= shares;
        payable(msg.sender).transfer(assetsOut);
    }
}
