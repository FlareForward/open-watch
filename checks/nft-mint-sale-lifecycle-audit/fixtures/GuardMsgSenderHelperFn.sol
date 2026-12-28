// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// NOVEL PROBE: OZ Context style _msgSender() guard (ERC-2771 aware contracts).
// Genuinely guarded. Expectation: rule 3 must NOT fire.
contract GuardMsgSenderHelperFn {
    address public owner;
    string public baseURI;

    function _msgSender() internal view returns (address) { return msg.sender; }

    function setBaseURI(string memory _uri) external {
        require(_msgSender() == owner, "not owner");
        baseURI = _uri;
    }
}
