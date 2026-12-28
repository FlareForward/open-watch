// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// A privileged setter whose ONLY modifier is Pausable-style (whenNotPaused), i.e.
// not an auth modifier. Under the v1 disclosed name-credit heuristic ANY modifier
// credits guard status, so the rule must NOT fire (fail toward under-flagging).
// This is part of the disclosed accepted limitation set.
contract PausableOnlySetter {
    bool public paused;
    address public owner;
    uint256 public feeBps;

    modifier whenNotPaused() {
        require(!paused, "paused");
        _;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    // Carries ONLY the Pausable-style modifier -> credited as guarded, no finding.
    function setFeeBps(uint256 _bps) external whenNotPaused {
        feeBps = _bps;
    }

    function setPaused(bool _p) external onlyOwner {
        paused = _p;
    }
}
