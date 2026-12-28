// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Shape 1 (GHSA-29h2-jr22-frmh): VestingWalletConfidential.release() calls
// confidentialBalanceOf on a caller-supplied, untrusted token and uses the
// returned handle directly in vesting-release logic with no ACL check that
// the token is authorized on the handle it returned.

type euint64 is uint256;

interface IERC7984 {
    function confidentialBalanceOf(address account) external returns (euint64);
}

contract VestingWalletConfidential {
    function release(IERC7984 token) public {
        euint64 balance = token.confidentialBalanceOf(address(this));
        _releaseVestedAmount(balance);
    }

    function _releaseVestedAmount(euint64 amount) internal {
        // vesting release logic omitted; consumes `amount` as if it were
        // trusted, without ever verifying ACL authorization on it.
    }
}
