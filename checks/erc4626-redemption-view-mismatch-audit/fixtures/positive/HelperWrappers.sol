pragma solidity ^0.8.24;

interface IRedeemableShare {
    function balanceOf(address) external view returns (uint256);
    function convertToAssets(uint256) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract HelperDrivenAccounting {
    IRedeemableShare internal immutable shareToken;

    constructor(IRedeemableShare target) {
        shareToken = target;
    }

    function _held(IRedeemableShare target) internal view returns (uint256) {
        return target.balanceOf(address(this));
    }

    function _gross(IRedeemableShare target, uint256 shares) internal view returns (uint256) {
        return target.convertToAssets(shares);
    }

    function managedAssets() external view returns (uint256) {
        return _gross(shareToken, _held(shareToken));
    }
}
