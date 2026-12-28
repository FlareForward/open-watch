// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRecords {
    struct Record {
        address owner;
        uint256 amount;
    }

    function getRecord(uint256 id) external view returns (Record memory);
    function owner() external view returns (address);
}

contract OwnerRecordFromStoredContract {
    address public owner;
    address internal immutable records;
    mapping(uint256 => uint256) public anchors;
    uint256 public fee;

    constructor(address records_) {
        owner = msg.sender;
        records = records_;
    }

    function setOwner(address newOwner) external {
        require(msg.sender == owner, "owner");
        owner = newOwner;
    }

    function setAnchor(uint256 id, uint256 anchor) external {
        IRecords.Record memory record = IRecords(records).getRecord(id);
        if (record.owner != msg.sender) revert("owner");
        anchors[id] = anchor;
    }

    function setFee(uint256 fee_) external {
        require(msg.sender == IRecords(records).owner(), "owner");
        fee = fee_;
    }
}
