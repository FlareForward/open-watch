pragma solidity ^0.8.20;

interface ManagerLike {
    function give(address owner, uint safe) external;
}

contract PrincipalProxyActions {
    function give(address manager, address owner, uint safe) external {
        ManagerLike(manager).give(owner, safe);
    }
}
