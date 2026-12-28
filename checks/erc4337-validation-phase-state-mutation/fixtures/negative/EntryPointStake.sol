// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

struct PackedUserOperation { address sender; uint256 nonce; bytes callData; bytes paymasterAndData; bytes signature; }

interface IEntryPoint {
    function depositTo(address account) external payable;
    function addStake(uint32 unstakeDelaySec) external payable;
}

contract EntryPointFundingOnly {
    IEntryPoint public entryPoint;

    function validatePaymasterUserOp(PackedUserOperation calldata, bytes32, uint256) external payable returns (bytes memory, uint256) {
        entryPoint.depositTo{value: msg.value}(address(this));
        entryPoint.addStake{value: 1 ether}(1);
        return ("", 0);
    }
}
