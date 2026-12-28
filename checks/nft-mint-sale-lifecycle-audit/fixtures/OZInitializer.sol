// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Reinit guarded by OpenZeppelin's `initializer` modifier. BENIGN -> REINITIALIZATION
// must NOT fire.
contract OZInitializer {
    address public owner;
    string public baseURI;

    function initialize(address _owner, string memory _uri) public initializer {
        owner = _owner;
        baseURI = _uri;
    }
}
