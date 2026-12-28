pragma solidity ^0.8.20;
contract UnrelatedAssemblyNegative {
    function digest(bytes calldata blob) external pure returns (bytes32 out) {
        assembly {
            let ptr := mload(0x40)
            calldatacopy(ptr, blob.offset, blob.length)
            out := keccak256(ptr, blob.length)
        }
    }
}
