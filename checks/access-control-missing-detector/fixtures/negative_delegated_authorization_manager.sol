// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IKeeperManager {
    function isAuthorizedKeeper(address account) external view returns (bool);
}

contract DelegatedAuthorizationManager {
    address private immutable MANAGER;
    address public treasury;

    error Unauthorized(address account);

    constructor(address manager) {
        MANAGER = manager;
    }

    function setTreasury(address next) external {
        if (!IKeeperManager(MANAGER).isAuthorizedKeeper(msg.sender)) {
            revert Unauthorized(msg.sender);
        }
        treasury = next;
    }
}
