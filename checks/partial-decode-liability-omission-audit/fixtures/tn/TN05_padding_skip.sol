pragma solidity ^0.8.20;

contract PaddingProjection {
    function systemMarker(bytes memory response) internal pure returns (uint256 version) {
        (, version) = abi.decode(response, (bytes32, uint256));
    }

    function backingMetadata(bytes memory response) external pure returns (uint256) {
        return systemMarker(response);
    }
}

