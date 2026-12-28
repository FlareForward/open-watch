// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// FP2 NARROWING pin (the fix must narrow the flip-back rule, not delete it). A
// genuinely-one-way flag `mintClosed` is closed one direction by closeMint() but
// can be flipped BACK to false by reopenMint(). Because `mintClosed` is a one-way
// flag (NOT the pause class), the flip-back must STILL FIRE ONE-WAY-LIFECYCLE.
contract OneWayFlipBack {
    bool public mintClosed;
    uint256 public totalSupply;
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    // mint is correctly gated on the flag in its own body -> sub-case A stays silent.
    function mint() external {
        require(!mintClosed, "closed");
        _safeMint(msg.sender);
        totalSupply += 1;
    }

    function closeMint() external onlyOwner {
        mintClosed = true;
    }

    // BUG: one-way flag flipped back to false -> ONE-WAY-LIFECYCLE-NOT-GUARDED fires.
    function reopenMint() external onlyOwner {
        mintClosed = false;
    }

    function _safeMint(address to) internal {}
}
