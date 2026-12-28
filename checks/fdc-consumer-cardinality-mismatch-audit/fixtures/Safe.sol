// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISafePayoutToken {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract FullPublicInputSettlement {
    ISafePayoutToken public immutable payout;
    mapping(address => uint256) public credited;

    constructor(ISafePayoutToken token) {
        payout = token;
    }

    function consumePublicInputs(
        bytes32 root,
        bytes32[] calldata proof,
        bytes32[] calldata committedLeaves,
        uint256
    ) external {
        require(_verifyProof(root, proof, committedLeaves), "bad proof");

        for (uint256 i = 0; i < committedLeaves.length; ++i) {
            uint256 amount = uint256(committedLeaves[i]);
            _credit(msg.sender, amount);
            require(payout.transfer(msg.sender, amount), "transfer failed");
        }
    }

    function _verifyProof(bytes32, bytes32[] calldata, bytes32[] calldata) internal pure returns (bool) {
        return true;
    }

    function _credit(address account, uint256 amount) internal {
        credited[account] += amount;
    }
}
