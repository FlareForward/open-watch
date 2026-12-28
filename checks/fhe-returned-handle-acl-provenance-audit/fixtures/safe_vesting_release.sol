// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Same shape as vulnerable_vesting_release.sol, but with an ACL/authorization
// check on the returned handle inserted BEFORE it is used in release logic.
// This is what the patched versions (0.3.2, 0.4.2, 0.5.2) do.

type euint64 is uint256;

interface IERC7984 {
    function confidentialBalanceOf(address account) external returns (euint64);
}

library FHE {
    function isSenderAllowed(euint64 handle) internal view returns (bool) {}
}

contract VestingWalletConfidential {
    function release(IERC7984 token) public {
        euint64 balance = token.confidentialBalanceOf(address(this));
        require(FHE.isSenderAllowed(balance), "token not ACL-authorized on handle");
        _releaseVestedAmount(balance);
    }

    function _releaseVestedAmount(euint64 amount) internal {
        // vesting release logic omitted
    }
}
