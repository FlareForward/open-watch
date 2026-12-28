pragma solidity ^0.8.20;

contract CompleteDecode {
    function backing(bytes memory response) external pure returns (uint256) {
        (uint256 supplied, uint256 borrowed) = abi.decode(response, (uint256, uint256));
        return supplied - borrowed;
    }
}

