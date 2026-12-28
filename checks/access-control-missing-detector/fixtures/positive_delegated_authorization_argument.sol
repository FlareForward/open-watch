// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IKeeperManagerArgument {
    function isAuthorizedKeeper(address account) external view returns (bool);
}

contract CallerSuppliedAuthorizationManager {
    address public treasury;

    error Unauthorized(address account);

    function setTreasury(address manager, address next) external {
        if (!IKeeperManagerArgument(manager).isAuthorizedKeeper(msg.sender)) {
            revert Unauthorized(msg.sender);
        }
        treasury = next;
    }
}
