// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract AddressParamSharedSupply {
    mapping(address => uint256) public lastMintBlock;
    uint256 public totalSupply;

    error SameBlock();

    function mintFor(address user, uint256 amount) external returns (uint256 minted) {
        if (block.number <= lastMintBlock[user]) revert SameBlock();
        minted = (amount * 1e18) / (totalSupply + 1);
        totalSupply += minted;
        lastMintBlock[user] = block.number;
    }
}
