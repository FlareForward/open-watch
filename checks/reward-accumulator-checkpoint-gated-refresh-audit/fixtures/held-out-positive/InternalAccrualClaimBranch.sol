// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

// Synthetic reconstruction for detector testing; this is not victim source.
interface IHeldOutAsset {
    function balanceOf(address account) external view returns (uint256);
}

contract InternalAccrualClaimBranch {
    IHeldOutAsset public immutable asset;
    uint256 public recordedAssets;
    uint256 public accumulatedYield;

    constructor(IHeldOutAsset asset_) {
        asset = asset_;
    }

    function processClaim(uint256 requestedAmount, bool performClaim) external {
        if (requestedAmount > 0) {
            _accrueYield();
        }

        if (performClaim) {
            recordedAssets = asset.balanceOf(address(this));
        }
    }

    function _accrueYield() internal {
        uint256 observedAssets = asset.balanceOf(address(this));
        uint256 gain = observedAssets - recordedAssets;
        accumulatedYield = accumulatedYield + gain;
    }
}
