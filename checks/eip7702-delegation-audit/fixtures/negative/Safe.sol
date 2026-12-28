// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract GuardedWallet {
    bytes32 private constant ERC7201_STORAGE_SLOT = keccak256("guarded.wallet.storage");
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    mapping(bytes32 => mapping(address => bool)) private roles;
    bool private initialized;

    modifier onlyRole(bytes32 role) {
        require(roles[role][msg.sender], "missing role");
        _;
    }

    function initialize(address admin) external onlyRole(ADMIN_ROLE) {
        require(!initialized, "already initialized");
        initialized = true;
        roles[ADMIN_ROLE][admin] = true;
    }
}
