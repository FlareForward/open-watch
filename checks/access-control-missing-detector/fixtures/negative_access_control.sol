// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AccessControl {
    mapping(bytes32 => mapping(address => bool)) internal _roles;
    bytes32 public constant DEFAULT_ADMIN_ROLE = 0x00;

    modifier onlyRole(bytes32 role) {
        _checkRole(role, msg.sender);
        _;
    }

    function hasRole(bytes32 role, address account) public view returns (bool) {
        return _roles[role][account];
    }

    function _checkRole(bytes32 role, address account) internal view {
        require(hasRole(role, account), "missing role");
    }
}

contract RoleGuardedVault is AccessControl {
    bytes32 public constant MANAGER_ROLE = keccak256("MANAGER_ROLE");
    uint256 public cap;

    constructor() {
        _roles[DEFAULT_ADMIN_ROLE][msg.sender] = true;
    }

    function setCap(uint256 newCap) external onlyRole(MANAGER_ROLE) {
        cap = newCap;
    }

    function grantManager(address account) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _roles[MANAGER_ROLE][account] = true;
    }
}
