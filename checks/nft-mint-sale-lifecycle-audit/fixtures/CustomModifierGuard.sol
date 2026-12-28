// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// FP3 regression pin. Privileged setters guarded by NON-obvious custom
// access-control modifiers whose names do NOT start with "only". A human auditor
// recognizes these as access control because their resolved in-file bodies assert
// msg.sender. BENIGN -> PRIVILEGED-FN-MISSING-ACCESS-CONTROL must NOT fire.
contract CustomModifierGuard {
    address public admin;
    address public owner;
    string public baseURI;
    uint256 public price;

    modifier authenticatedAdmin() {
        require(msg.sender == admin, "not admin");
        _;
    }

    modifier gatedByGovernance() {
        require(msg.sender == owner, "not gov");
        _;
    }

    function setBaseURI(string memory _uri) external authenticatedAdmin {
        baseURI = _uri;
    }

    function setPrice(uint256 _p) external gatedByGovernance {
        price = _p;
    }
}
