pragma solidity ^0.8.20;

contract SafeStorageBytesDelete {
    bytes private stored;

    function clear(uint256 i) external {
        delete stored[i];
    }
}
