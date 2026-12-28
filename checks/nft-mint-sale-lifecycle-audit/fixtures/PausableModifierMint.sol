// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// FP1 + FP2 regression pin. The mint is gated on the lifecycle flag via a
// `whenNotPaused` MODIFIER (the flag `paused` is referenced in the modifier body,
// not in the mint body) -- the common OpenZeppelin Pausable pattern -- and pause is
// legitimately reopenable via setPaused(bool). BENIGN -> ZERO findings:
//   * ONE-WAY-LIFECYCLE-NOT-GUARDED (sub-case A) must NOT fire on `mint` (gated by
//     the resolved modifier body).
//   * ONE-WAY-LIFECYCLE-NOT-GUARDED (sub-case B) must NOT fire on `setPaused`
//     (the pause class is intentionally two-way, not a one-way flip-back).
contract PausableModifierMint {
    uint256 public constant MAX_SUPPLY = 1000;
    uint256 public totalSupply;
    bool public paused;
    address public owner;

    modifier whenNotPaused() {
        require(!paused, "paused");
        _;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function mint(uint256 quantity) external whenNotPaused {
        require(totalSupply + quantity <= MAX_SUPPLY, "cap");
        for (uint256 i = 0; i < quantity; i++) {
            _safeMint(msg.sender);
            totalSupply += 1;
        }
    }

    function setPaused(bool _p) external onlyOwner {
        paused = _p;
    }

    function _safeMint(address to) internal {}
}
