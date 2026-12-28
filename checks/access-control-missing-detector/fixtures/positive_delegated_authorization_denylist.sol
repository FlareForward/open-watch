// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IKeeperDenyList {
    function isAuthorizedKeeper(address account) external view returns (bool);
}

contract DelegatedAuthorizationDenyList {
    address private constant MANAGER = address(0x1234);
    address public treasury;

    error Blocked(address account);

    function setTreasury(address next) external {
        if (IKeeperDenyList(MANAGER).isAuthorizedKeeper(msg.sender)) {
            revert Blocked(msg.sender);
        }
        treasury = next;
    }
}
