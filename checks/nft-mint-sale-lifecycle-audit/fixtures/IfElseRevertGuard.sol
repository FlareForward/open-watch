// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// RECOGNITION-GAP + RECLASSIFICATION PIN: this setter IS genuinely guarded, but
// by an if/else-revert shape -- the revert lives in the ELSE branch, not in the
// guarded-if branch that the crediting heuristic reads. Rule 3 therefore fires
// (known recognition gap, disclosed in README.md), and it must
// fire at ADVISORY (INFO) severity as a review prompt, not as a HIGH finding.
contract IfElseRevertGuard {
    address public owner;
    string public baseURI;

    error NotOwner();

    function setBaseURI(string memory _uri) external {
        if (msg.sender == owner) {
            baseURI = _uri;
        } else {
            revert NotOwner();
        }
    }
}
