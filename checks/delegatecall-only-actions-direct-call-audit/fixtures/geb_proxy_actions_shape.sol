pragma solidity ^0.8.20;

interface ManagerLike {
    function quitSystem(uint safe, address dst) external;
}

contract GebProxyActions {
    function freeETH(uint wad) external {
        payable(msg.sender).transfer(wad);
    }

    function quitSystem(
        address manager,
        uint safe,
        address dst
    ) external {
        ManagerLike(manager).quitSystem(safe, dst);
    }
}
