// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// NOVEL TRUE POSITIVE: privileged functions the builder's fixtures never used
// (configureSale, toggleMint, sweepFunds). No modifier, no msg.sender guard.
// msg.sender appears only in an event emission (must not credit).
// Expectation: rule 3 MUST fire on all three.
contract TrulyUnguardedNovel {
    event Configured(address by);
    uint256 public price;
    bool public mintOn;

    function configureSale(uint256 _p) external {
        price = _p;
        emit Configured(msg.sender);
    }

    function toggleMint() external {
        mintOn = !mintOn;
    }

    function sweepFunds(address payable to) external {
        to.transfer(address(this).balance);
    }
}
