pragma solidity ^0.8.24;

interface IExitPreview {
    function balanceOf(address) external view returns (uint256);
    function convertToAssets(uint256) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract PreviewHelperAccounting {
    IExitPreview internal venue;

    function _redeemValue(IExitPreview target, uint256 shares) internal view returns (uint256) {
        return target.previewRedeem(shares);
    }

    function totalValue() external view returns (uint256) {
        return _redeemValue(venue, venue.balanceOf(address(this)));
    }
}
