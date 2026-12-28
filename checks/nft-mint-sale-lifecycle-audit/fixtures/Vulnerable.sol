// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Triggers all five archetype invariant violations.
contract VulnerableLot {
    uint256 public constant MAX_SUPPLY = 1000;
    uint256 public constant MINT_PRICE = 0.5 ether;
    uint256 public totalSupply;
    address public owner;
    string public baseURI;
    bool public closed;

    // (5) REINITIALIZATION: no initializer modifier, no !initialized guard.
    function initialize(address _owner, string memory _uri) public {
        owner = _owner;
        baseURI = _uri;
    }

    // (1) SUPPLY-CAP-BYPASS off-by-one: pre-loop supply checked against MAX with no +quantity.
    // (2) MINT-PAYMENT-BYPASS: payable, MINT_PRICE exists, msg.value never required.
    // (4) mint path not gated on `closed`.
    function mint(uint256 quantity) public payable {
        require(totalSupply <= MAX_SUPPLY, "cap");
        for (uint256 i = 0; i < quantity; i++) {
            _safeMint(msg.sender);
            totalSupply += 1;
        }
    }

    // (1) SUPPLY-CAP-BYPASS missing: variable-quantity loop mint, no cap guard at all.
    function airdrop(address[] memory recipients) public {
        for (uint256 i = 0; i < recipients.length; i++) {
            _safeMint(recipients[i]);
            totalSupply += 1;
        }
    }

    // (3) PRIVILEGED-FN-MISSING-ACCESS-CONTROL: public setter, no modifier.
    function setBaseURI(string memory _uri) public {
        baseURI = _uri;
    }

    // (3) PRIVILEGED-FN-MISSING-ACCESS-CONTROL: withdraw, no modifier.
    function withdraw() public {
        payable(msg.sender).transfer(address(this).balance);
    }

    // (4) close sets the flag true...
    function close() public {
        closed = true;
    }

    // (4) ...but reopen flips it back to false -> not one-way.
    function reopen() public {
        closed = false;
    }

    function _safeMint(address to) internal {}
}
