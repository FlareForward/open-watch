pragma solidity ^0.8.20;

contract LeadingSkipAccounting {
    function readEquity(bytes memory response) internal pure returns (uint256 equity) {
        (, equity, uint256 nonce) = abi.decode(response, (uint256, uint256, uint256));
        nonce;
    }

    function nav(bytes memory response) external pure returns (uint256) {
        return readEquity(response);
    }
}

