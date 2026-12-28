// SPDX-License-Identifier: MIT
// RECONSTRUCTION FIXTURE: authored for detector testing; this is not upstream RedSonic/Reddio source.
pragma solidity ^0.8.24;

interface IERC20LikeNonDominating {
    function balanceOf(address account) external view returns (uint256);
}

contract ReconstructedVTokenNonDominating {
    constructor(string memory, string memory, uint8, address) {}
}

contract PositiveNonDominatingUniquenessCheck {
    mapping(address => address) public vTokenOf;
    mapping(address => uint256) public totalShares;

    function registerErc20(address erc20, bool runCheck) external returns (address) {
        if (runCheck) {
            require(vTokenOf[erc20] == address(0), "already registered");
        }
        address vToken = this.createToken("Reconstructed rsvETH", "rsv", 18);
        vTokenOf[erc20] = vToken;
        totalShares[erc20] = 1e18;
        return vToken;
    }

    function createToken(string memory name, string memory symbol, uint8 decimals) external returns (address) {
        if (msg.sender != address(this)) {
            revert("Only self allowed");
        }
        return _createToken(name, symbol, decimals);
    }

    function _createToken(string memory name, string memory symbol, uint8 decimals) internal returns (address) {
        ReconstructedVTokenNonDominating token = new ReconstructedVTokenNonDominating(name, symbol, decimals, address(this));
        return address(token);
    }

    function getTotalAssetBalance(address asset) public view returns (uint256) {
        return getRemainingBalance(asset);
    }

    function getRemainingBalance(address asset) public view returns (uint256) {
        return IERC20LikeNonDominating(asset).balanceOf(address(this));
    }
}
