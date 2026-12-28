// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract CachedDecimalsPricer {
    uint256 public constant TOKEN_SCALE = 1e18;
    mapping(address => uint256) public minted;

    function mintQuote(uint256 units, uint256 quotePerWholeToken) external returns (uint256 out) {
        out = units * quotePerWholeToken / TOKEN_SCALE;
        minted[msg.sender] += out;
    }
}
