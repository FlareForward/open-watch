// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

// Synthetic reconstruction for detector testing; this is not victim source.
contract ModifierWrappedEthAccrual {
    uint256 public accountedEther;
    uint256 public cumulativeRewards;

    modifier accrueBeforeBody() {
        uint256 liveEther = address(this).balance;
        uint256 pending = liveEther - accountedEther;
        cumulativeRewards += pending;
        _;
    }

    receive() external payable {}

    function settle(bool synchronize) external accrueBeforeBody {
        if (!synchronize) {
            return;
        }

        accountedEther = address(this).balance;
    }
}
