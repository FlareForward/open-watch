pragma solidity ^0.8.20;

contract CallerSubtractsLiability {
    function suppliedBalance(bytes memory response) internal pure returns (uint256 supplied) {
        (supplied, , ) = abi.decode(response, (uint256, uint256, uint256));
    }

    function readBorrowed(bytes memory response) internal pure returns (uint256 borrowed) {
        (, borrowed, ) = abi.decode(response, (uint256, uint256, uint256));
    }

    function backing(bytes memory response) external pure returns (uint256) {
        return suppliedBalance(response) - readBorrowed(response);
    }
}

