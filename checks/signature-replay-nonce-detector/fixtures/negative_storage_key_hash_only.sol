// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract StorageKeyHashOnly {
    mapping(bytes32 => uint256) public records;

    function writeRecord(address owner, uint256 id, uint256 value) external {
        bytes32 storageKey = keccak256(abi.encodePacked(owner, id));
        records[storageKey] = value;
    }
}
