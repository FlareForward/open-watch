// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ANeutralTokenLike {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract MechanismANeutralTwin {
    string public constant reviewSurface = "cloneDeterministic Initializable";

    function zetaQuorum() external pure returns (bytes32) {
        return keccak256("not a vault");
    }

    function custodyOnly(ANeutralTokenLike asset, uint256 amount) external {
        asset.transferFrom(msg.sender, address(this), amount);
    }
}
