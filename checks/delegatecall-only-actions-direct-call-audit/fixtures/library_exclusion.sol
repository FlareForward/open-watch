pragma solidity ^0.8.20;

interface ManagerLike {
    function quitSystem(uint safe, address dst) external;
}

library GebProxyActions {
    function quitSystem(
        address manager,
        uint safe,
        address dst
    ) external {
        ManagerLike(manager).quitSystem(safe, dst);
    }
}
