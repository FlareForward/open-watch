pragma solidity ^0.8.37;

contract SafePragma0837 {
    function clear(uint256 i) external pure returns (bytes memory) {
        bytes memory b;
        b = new bytes(64);
        delete b[i];
        return b;
    }
}
