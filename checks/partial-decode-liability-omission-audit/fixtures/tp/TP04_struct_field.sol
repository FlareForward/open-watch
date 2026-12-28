pragma solidity ^0.8.20;

contract StructFieldAccounting {
    struct Snapshot {
        uint256 supplied;
        uint256 borrowed;
        uint256 timestamp;
    }

    function readSnapshot(bytes memory response) internal pure returns (uint256) {
        Snapshot memory record = abi.decode(response, (Snapshot));
        return record.supplied;
    }

    function backing(bytes memory response) external pure returns (uint256) {
        return readSnapshot(response);
    }
}

