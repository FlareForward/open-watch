// Realistic adapter wrapper preserving the measured six-line function shape.
pragma solidity ^0.8.24;

interface IERC4626Like {
    function asset() external view returns (address);
    function balanceOf(address owner) external view returns (uint256);
    function convertToAssets(uint256 shares) external view returns (uint256);
    function previewRedeem(uint256 shares) external view returns (uint256);
    function redeem(uint256 shares, address receiver, address owner) external returns (uint256);
}

interface IERC20Like {
    function approve(address spender, uint256 value) external returns (bool);
    function transfer(address receiver, uint256 value) external returns (bool);
}

contract GenericAdapterWrapper {
    IERC4626Like public immutable vault;
    address public immutable controller;

    error NotController();

    constructor(IERC4626Like target, address owner) {
        vault = target;
        controller = owner;
        IERC20Like(target.asset()).approve(address(target), type(uint256).max);
    }

    modifier onlyController() {
        if (msg.sender != controller) revert NotController();
        _;
    }

    function shareBalance() public view returns (uint256) {
        return vault.balanceOf(address(this));
    }

    function realAssets()
        public
        view
        returns (uint256 assets)
    {
        return vault.convertToAssets(
            vault.balanceOf(address(this))
        );
    }

    function exit(address receiver) external onlyController returns (uint256 assets) {
        uint256 shares = vault.balanceOf(address(this));
        assets = vault.redeem(shares, receiver, address(this));
    }
}
