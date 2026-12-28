// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ChildVault {
    address public owner;
    address public config;

    constructor() {
        owner = msg.sender;
    }

    function setConfig(address value) external {
        require(msg.sender == owner, "owner");
        config = value;
    }
}

interface IRecords {
    struct Record {
        address owner;
        uint256 amount;
    }

    function getRecord(uint256 id) external view returns (Record memory);
    function owner() external view returns (address);
}

contract ExternalCallIsNotAGuard {
    address public owner;
    address public latestVault;
    uint256 public value;

    constructor() {
        owner = msg.sender;
    }

    function setOwner(address newOwner) external {
        require(msg.sender == owner, "owner");
        owner = newOwner;
    }

    // The child checks its own caller, which is this contract, so anyone can call here.
    function openCreate(address config) external {
        ChildVault vault = new ChildVault();
        vault.setConfig(config);
        latestVault = address(vault);
    }

    // The caller chooses the contract that answers, so the answer proves nothing.
    function openRecord(IRecords records, uint256 id, uint256 value_) external {
        require(records.getRecord(id).owner == msg.sender, "owner");
        value = value_;
    }
}
