// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRescueAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract OwnerRescueTokens {
    address public immutable owner;
    uint256 public emergencyMode;

    constructor() { owner = msg.sender; }

    modifier onlyOwner() {
        require(msg.sender == owner, "owner only");
        _;
    }

    function rescueTokens(IRescueAsset token, address recipient) external onlyOwner {
        if (emergencyMode == 0) {
            token.transfer(recipient, token.balanceOf(address(this)));
        }
    }
}
