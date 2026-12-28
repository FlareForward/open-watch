pragma solidity ^0.8.24;

interface IQuoteVault {
    function convertToAssets(uint256) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract QuoteService {
    IQuoteVault internal vault;

    function quoteAssets(uint256 userShares) external view returns (uint256) {
        return vault.convertToAssets(userShares);
    }
}
