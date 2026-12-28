// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Negative guard for the AVG_HELPER_RE widen. A benign identifier
/// `averageBlockTime` -- which literally contains the substring "average" --
/// is used only as a plain state VARIABLE, never as a helper CALL. The widened
/// helper regex stays anchored to a call form (name immediately followed by
/// `(`), so this must produce ZERO findings. The redemption still mutates a
/// V-like state var, so the only thing that could (wrongly) fire is the helper
/// over-matching the variable name.
contract ProbeBenignAverage {
    uint256 public reservePool;      // reserve (V)
    uint256 public totalShares;      // supply (V)
    uint256 public averageBlockTime; // benign: substring "average", not a call
    mapping(address => uint256) public balanceOf;

    function redeem(uint256 sharesToBurn) external returns (uint256 assetsOut) {
        // Single up-front quote -- no post-mutation re-read, no averaging.
        uint256 price = (reservePool * 1e18) / totalShares;

        // averageBlockTime referenced as a plain variable, NOT `average(...)`.
        uint256 staleness = block.timestamp / averageBlockTime;
        require(staleness < 1000, "stale");

        assetsOut = (sharesToBurn * price) / 1e18;

        // Mutate the same reserve/supply variables (so the function is in scope).
        totalShares = totalShares - sharesToBurn;
        reservePool = reservePool - assetsOut;
        balanceOf[msg.sender] -= sharesToBurn;
        payable(msg.sender).transfer(assetsOut);
    }
}
