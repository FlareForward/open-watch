// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// DISCLOSED-LIMITATION PIN (v1 maintainer decision, locked). `restricted` and
// `authorized` are decoy NO-OP modifiers whose bodies assert nothing, so the
// setters they decorate are truly unguarded -- but the v1 name-credit heuristic
// credits ANY modifier as a guard and fails toward UNDER-flagging by design.
// Expected under v1: PRIVILEGED-FN-MISSING-ACCESS-CONTROL does NOT fire (ABSENT).
// This accepted miss is documented in README.md under "What it does not catch".
contract EmptyNamedModifier {
    string public baseURI;
    uint256 public quantity;

    modifier restricted() {
        _;
    }

    modifier authorized() {
        _;
    }

    function setBaseURI(string memory _uri) external restricted {
        baseURI = _uri;
    }

    function setSupply(uint256 _q) external authorized {
        quantity = _q;
    }
}
