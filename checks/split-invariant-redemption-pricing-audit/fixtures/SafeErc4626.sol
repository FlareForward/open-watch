// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Clean control: an ordinary ERC-4626 redeem using a single share-rate
/// conversion (convertToAssets). One rate read, applied once to the whole
/// amount -- no endpoint averaging of a pre/post rate. This guards against the
/// detector over-firing on the most common redemption shape in the wild.
/// Must be SILENT.
contract SafeErc4626 {
    uint256 private _totalAssets;    // reserve (V)
    uint256 private _totalSupply;    // supply (V)
    address public asset;
    mapping(address => uint256) public balanceOf;

    function totalAssets() public view returns (uint256) {
        return _totalAssets;
    }

    function totalSupply() public view returns (uint256) {
        return _totalSupply;
    }

    /// Single share rate, no pre/post average.
    function convertToAssets(uint256 shares) public view returns (uint256) {
        return (shares * totalAssets()) / totalSupply();
    }

    function redeem(uint256 shares, address receiver, address owner)
        external
        returns (uint256 assets)
    {
        assets = convertToAssets(shares);

        _totalSupply = _totalSupply - shares;
        _totalAssets = _totalAssets - assets;
        balanceOf[owner] -= shares;
        payable(receiver).transfer(assets);
    }
}
