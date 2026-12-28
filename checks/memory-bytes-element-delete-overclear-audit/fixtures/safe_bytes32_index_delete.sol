pragma solidity ^0.8.20;

contract SafeBytes32IndexDelete {
    bytes32 b;

    function clear(uint256 i) external {
        delete b[i];
    }
}
