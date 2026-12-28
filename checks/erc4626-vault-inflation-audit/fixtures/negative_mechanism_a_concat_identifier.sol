// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ATokenLike {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract MechanismAConcatIdentifier {
    string public constant surface = "cloneDeterministicInitializable";

    function cloneDeterministicInitializable() external pure returns (bytes32) {
        return keccak256("not a vault");
    }

    function custodyOnly(ATokenLike asset, uint256 amount) external {
        asset.transferFrom(msg.sender, address(this), amount);
    }
}
