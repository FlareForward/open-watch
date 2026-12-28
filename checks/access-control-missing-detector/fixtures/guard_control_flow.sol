// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

abstract contract GuardBase {
    struct AccountRecord {
        address administrator;
    }

    address public owner;
    address public token;
    address public treasury;
    bool public publicMode;
    mapping(address => uint256) public balances;
    mapping(address => bool) public authorized;
    mapping(address => bool) public blocked;
    mapping(uint256 => AccountRecord) public records;
    mapping(bytes32 => mapping(address => bool)) private roles;

    error Unauthorized();

    modifier onlyInheritedOwner() {
        require(msg.sender == owner, "owner");
        _;
    }

    function _msgSender() internal view returns (address) {
        return msg.sender;
    }

    function hasRole(bytes32 role, address account) public view returns (bool) {
        return roles[role][account];
    }

    function _checkRole(bytes32 role) internal view {
        if (!hasRole(role, _msgSender())) revert Unauthorized();
    }

    modifier onlyRole(bytes32 role) {
        _checkRole(role);
        _;
    }
}

contract Probe is GuardBase {
    bytes32 private constant MANAGER_ROLE = keccak256("MANAGER_ROLE");

    function openBalance(address next) external {
        require(balances[msg.sender] > 0, "balance");
        treasury = next;
    }

    function openDenyList(address next) external {
        require(!blocked[msg.sender], "blocked");
        treasury = next;
    }

    function openDenyListIf(address next) external {
        if (blocked[msg.sender]) revert Unauthorized();
        treasury = next;
    }

    function openHelper(address next) external {
        _needsToken();
        treasury = next;
    }

    function _needsToken() internal view {
        require(token != address(0), "token");
    }

    function openInverted(address next) external {
        require(msg.sender != owner, "owner rejected");
        treasury = next;
    }

    function openNoRevert(address next) external {
        bool isOwner = msg.sender == owner;
        if (isOwner) next = token;
        treasury = next;
    }

    function openSelfSupplied(address claimedOwner, address next) external {
        require(msg.sender == claimedOwner, "claim");
        treasury = next;
    }

    function openBranch(address next, bool guardedBranch) external {
        if (guardedBranch) require(msg.sender == owner, "owner");
        treasury = next;
    }

    function openOrEscape(address next) external {
        require((msg.sender == owner && next != address(0)) || publicMode, "gate");
        treasury = next;
    }

    function openAfterWrite(address next) external {
        treasury = next;
        require(_msgSender() == owner, "late owner");
    }

    function openPlain(address next) external {
        treasury = next;
    }

    modifier onlyAuthorized() {
        if (!authorized[msg.sender]) revert Unauthorized();
        _;
    }

    function shutInherited(address next) external onlyInheritedOwner {
        treasury = next;
    }

    function shutMapping(address next) external onlyAuthorized {
        treasury = next;
    }

    function shutMsgSender(address next) external {
        require(_msgSender() == owner, "owner");
        treasury = next;
    }

    function _storedOwner() internal view returns (address) {
        return owner;
    }

    function shutStoredGetter(address next) external {
        require(msg.sender == _storedOwner(), "stored owner");
        treasury = next;
    }

    function shutRole(address next) external onlyRole(MANAGER_ROLE) {
        treasury = next;
    }

    function shutRecord(uint256 id, address next) external {
        require(msg.sender == records[id].administrator, "record administrator");
        treasury = next;
    }

    function shutBooleanLocal(address next) external {
        bool ownerAllowed = msg.sender == owner;
        bool tokenAllowed = msg.sender == token;
        if (!ownerAllowed && !tokenAllowed) revert Unauthorized();
        treasury = next;
    }

    function shutHelper(address next) external {
        _checkOwner();
        treasury = next;
    }

    function _checkOwner() internal view {
        if (msg.sender != owner) revert Unauthorized();
    }
}
