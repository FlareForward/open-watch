// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// TRUE POSITIVE for the v1 access-control heuristic: privileged state-changing
// functions with NO modifier of any kind and NO msg.sender-based require/if-revert
// check anywhere in the body. PRIVILEGED-FN-MISSING-ACCESS-CONTROL MUST fire on
// both setBaseURI and withdraw. (withdraw USES msg.sender as a transfer target,
// which is not a guard and must not be credited as one.)
contract UnguardedSetter {
    string public baseURI;

    function setBaseURI(string memory _uri) external {
        baseURI = _uri;
    }

    function withdraw() external {
        payable(msg.sender).transfer(address(this).balance);
    }
}
