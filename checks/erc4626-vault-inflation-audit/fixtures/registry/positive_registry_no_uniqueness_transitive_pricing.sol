// SPDX-License-Identifier: MIT
// RECONSTRUCTION FIXTURE: authored for detector testing; this is not upstream RedSonic/Reddio source.
pragma solidity ^0.8.24;

interface IERC20LikePositive {
    function balanceOf(address account) external view returns (uint256);
}

contract ReconstructedVTokenPositive {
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

contract PositiveRegistryNoUniquenessTransitivePricing {
    mapping(address => address) public vTokenOf;
    mapping(address => uint256) public totalShares;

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
        ReconstructedVTokenPositive token = new ReconstructedVTokenPositive(name, symbol, decimals, address(this));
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
        return getProviderBalance(asset) + getRemainingBalance(asset);
    }

    function getProviderBalance(address asset) internal pure returns (uint256) {
        asset;
        return 0;
    }

    function getRemainingBalance(address asset) public view returns (uint256) {
        return IERC20LikePositive(asset).balanceOf(address(this));
    }
}
