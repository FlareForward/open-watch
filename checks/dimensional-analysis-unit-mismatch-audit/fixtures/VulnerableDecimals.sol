// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Metadata {
    function decimals() external view returns (uint8);
}

contract RuntimeDecimalsPricer {
    mapping(address => uint256) public minted;

    function mintQuote(address token, uint256 units, uint256 quotePerWholeToken) external returns (uint256 out) {
        uint8 d = IERC20Metadata(token).decimals();
        uint256 scale = 10 ** d;
        out = units * quotePerWholeToken / scale;
        minted[msg.sender] += out;
    }
}
