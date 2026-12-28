// SPDX-License-Identifier: MIT
// RECONSTRUCTION FIXTURE: authored for detector testing; this is not upstream RedSonic/Reddio source.
pragma solidity ^0.8.24;

contract ReconstructedVTokenInternalAccounting {
    string public name;
    string public symbol;
    uint8 public decimals;
    address public owner;

    constructor(string memory tokenName, string memory tokenSymbol, uint8 tokenDecimals, address tokenOwner) {
        name = tokenName;
        symbol = tokenSymbol;
        decimals = tokenDecimals;
        owner = tokenOwner;
    }
}

contract NegativeInternalAccountingPricing {
    mapping(address => address) public vTokenOf;
    mapping(address => uint256) public totalShares;
    mapping(address => uint256) public totalDeposited;

    event TokenRegistered(address indexed erc20, address indexed vToken);

    function registerErc20(address erc20) external returns (address) {
        address vToken = this.createToken("Reconstructed rsvETH", "rsv", 18);
        vTokenOf[erc20] = vToken;
        totalShares[erc20] = 1e18;
        emit TokenRegistered(erc20, vToken);
        return vToken;
    }

    function createToken(
        string memory name,
        string memory symbol,
        uint8 decimals
    ) external returns (address) {
        require(msg.sender == address(this), "Only self allowed");
        return _createToken(name, symbol, decimals);
    }

    function _createToken(
        string memory name,
        string memory symbol,
        uint8 decimals
    ) internal returns (address) {
        ReconstructedVTokenInternalAccounting token = new ReconstructedVTokenInternalAccounting(name, symbol, decimals, address(this));
        return address(token);
    }

    function erc20ToVTokenAmount(address asset, uint256 amount) public view returns (uint256) {
        uint256 totalAssets = getTotalAssetBalance(asset);
        if (totalAssets == 0 || totalShares[asset] == 0) {
            return amount;
        }
        return (amount * totalShares[asset]) / totalAssets;
    }

    function getTotalAssetBalance(address asset) public view returns (uint256) {
        return getRemainingBalance(asset);
    }

    function getRemainingBalance(address asset) public view returns (uint256) {
        return totalDeposited[asset];
    }
}
