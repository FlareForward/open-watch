// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IUnitToken {
    function balanceOf(address account) external view returns (uint256);
}

interface IRemoteShelf {
    function convertToAssets(uint256 shares) external view returns (uint256);
}

contract NorthPoolRouter {
    IUnitToken public immutable assetToken;
    IRemoteShelf[] public shelves;
    mapping(address => uint256) public shareLedger;
    uint256 public shareSupply;

    constructor(IUnitToken assetToken_) {
        assetToken = assetToken_;
    }

    function totalAssets() public view returns (uint256 value) {
        for (uint256 i = 0; i < shelves.length; ++i) {
            IRemoteShelf shelf = shelves[i];
            uint256 outsideUnits = assetToken.balanceOf(address(shelf));
            uint256 markedAssets = shelf.convertToAssets(outsideUnits);
            value += markedAssets;
        }
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        uint256 supply = shareSupply;
        uint256 liveNav = totalAssets();
        shares = supply == 0 ? assets : assets * supply / liveNav;
        shareLedger[msg.sender] += shares;
        shareSupply = supply + shares;
    }

    function redeem(uint256 shares) external returns (uint256 assets) {
        assets = shares * totalAssets() / shareSupply;
        shareLedger[msg.sender] -= shares;
        shareSupply -= shares;
    }
}
