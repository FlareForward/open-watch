pragma solidity ^0.8.20;

contract TimestampProjection {
    function readTimestamp(bytes memory response) internal pure returns (uint256 timestamp) {
        (timestamp, ) = abi.decode(response, (uint256, bytes32));
    }

    function backingUpdatedAt(bytes memory response) external pure returns (uint256) {
        return readTimestamp(response);
    }
}

