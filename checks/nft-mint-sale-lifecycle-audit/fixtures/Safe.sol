// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Correct guards for all five invariants -> must produce ZERO findings.
contract SafeLot {
    uint256 public constant MAX_SUPPLY = 1000;
    uint256 public constant MINT_PRICE = 0.5 ether;
    uint256 public totalSupply;
    address public owner;
    string public baseURI;
    bool public closed;
    bool private initialized;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    // (5) guarded init: !initialized require then set.
    function initialize(address _owner, string memory _uri) public {
        require(!initialized, "already initialized");
        initialized = true;
        owner = _owner;
        baseURI = _uri;
    }

    // (1) full cap guard, (2) payment guard, (4) gated on closed.
    function mint(uint256 quantity) public payable {
        require(!closed, "sale closed");
        require(totalSupply + quantity <= MAX_SUPPLY, "exceeds max supply");
        require(msg.value >= MINT_PRICE * quantity, "underpaid");
        for (uint256 i = 0; i < quantity; i++) {
            _safeMint(msg.sender);
            totalSupply += 1;
        }
    }

    // (3) access-controlled setter.
    function setBaseURI(string memory _uri) public onlyOwner {
        baseURI = _uri;
    }

    // (3) access-controlled withdraw.
    function withdraw() public onlyOwner {
        payable(owner).transfer(address(this).balance);
    }

    // (4) one-way finalize: only ever sets closed = true.
    function close() public onlyOwner {
        closed = true;
    }

    function _safeMint(address to) internal {}
}
