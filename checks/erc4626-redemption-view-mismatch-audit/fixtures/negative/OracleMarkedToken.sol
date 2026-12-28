pragma solidity ^0.8.24;

interface IERC20Balance {
    function balanceOf(address) external view returns (uint256);
}

interface IPriceFeed {
    function latestAnswer() external view returns (uint256);
}

contract InventoryValue {
    IERC20Balance internal token;
    IPriceFeed internal feed;

    function inventoryValue() external view returns (uint256) {
        return token.balanceOf(address(this)) * feed.latestAnswer() / 1e18;
    }
}
