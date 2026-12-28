pragma solidity ^0.8.20;

contract LocalLiabilityRead {
    function totalAssets(bytes memory response) external pure returns (uint256) {
        (uint256 deposited, , uint256 debt) = abi.decode(response, (uint256, uint256, uint256));
        return deposited - debt;
    }
}

