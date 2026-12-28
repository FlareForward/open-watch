// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IMigrationPair { function sync() external; }

contract OwnerMultisigMigration {
    mapping(address => uint256) public balances;
    address public immutable oldPair;
    address public immutable newTreasury;
    address public immutable ownerMultisig;
    bool public migrated;

    constructor(address oldPair_, address newTreasury_, address ownerMultisig_) {
        oldPair = oldPair_;
        newTreasury = newTreasury_;
        ownerMultisig = ownerMultisig_;
    }

    modifier onlyOwnerMultisig() {
        require(msg.sender == ownerMultisig, "multisig only");
        _;
    }

    function migrateOnce(uint256 amount) external onlyOwnerMultisig {
        require(!migrated);
        migrated = true;
        balances[oldPair] -= amount;
        balances[newTreasury] += amount;
        IMigrationPair(oldPair).sync();
    }
}
