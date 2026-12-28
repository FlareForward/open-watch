pragma solidity ^0.8.20;

contract VulnerableMemoryBytesDelete {
    function clear(uint256 i) external pure returns (bytes memory) {
        bytes memory b;
        b = new bytes(64);
        delete b[i];
        return b;
    }
}
