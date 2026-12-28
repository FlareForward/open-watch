pragma solidity ^0.8.20;

contract SafeWholeArrayDelete {
    function clear() external pure returns (bytes memory) {
        bytes memory b;
        b = new bytes(64);
        delete b;
        return b;
    }
}
