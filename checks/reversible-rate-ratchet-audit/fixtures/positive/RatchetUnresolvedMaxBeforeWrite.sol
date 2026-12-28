// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "MissingMath.sol";

interface IRatchetMaxPrice { function pricePerShare() external view returns (uint256); }

contract RatchetUnresolvedMaxBeforeWrite {
    IRatchetMaxPrice public ext;
    uint256 public best;
    uint256 public rewardIdx;

    function settle() external {
        uint256 b = best;
        uint256 n = Math.max(ext.pricePerShare(), b);
        rewardIdx += n - b;
        best = n;
    }
}
