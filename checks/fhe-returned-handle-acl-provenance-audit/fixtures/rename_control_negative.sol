// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// RENAME CONTROL (negative): both documented textual conditions are present
// somewhere in this file -- a call to confidentialBalanceOf, and a use site
// downstream with no ACL check -- but they are NOT the same value. The
// handle returned by confidentialBalanceOf is bound to `untrackedHandle`,
// which is never used again. The identifier actually passed to the release
// logic, `preApprovedAmount`, comes from an entirely different source (a
// caller-supplied parameter), so the two documented conditions do not bind
// to the same identifier.
//
// A pure text-regex detector that matches "confidentialBalanceOf(" AND "a
// use with no nearby isAllowed" as two INDEPENDENT conditions over the same
// file would still fire here. A real dataflow-bound detector must not,
// because there is no path from the untrusted external return value to the
// use site. If this fixture produces a finding, the detector has the known
// false-positive shape and must be fixed, not this fixture.

type euint64 is uint256;

interface IERC7984 {
    function confidentialBalanceOf(address account) external returns (euint64);
}

contract VestingWalletConfidential {
    function release(IERC7984 token, euint64 preApprovedAmount) public {
        euint64 untrackedHandle = token.confidentialBalanceOf(address(this));
        _releaseVestedAmount(preApprovedAmount);
    }

    function _releaseVestedAmount(euint64 amount) internal {
        // vesting release logic omitted
    }
}
