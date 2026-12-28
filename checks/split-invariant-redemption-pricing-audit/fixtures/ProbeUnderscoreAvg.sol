// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Same split-invariant redemption-pricing bug class as VulnDefund, but the
/// endpoint average is computed through an UNDERSCORE-PREFIXED named helper
/// `_avg(...)`. Before the AVG_HELPER_RE widen this evaded detection because
/// there is no word boundary between `_` and a letter, so `\b(?:avg|...)`
/// never anchored on `_avg`. This fixture is a genuine violation: it averages
/// a pre-mutation reserve/supply-derived price and a post-mutation one that
/// straddle the very supply write this function performs.
contract ProbeUnderscoreAvg {
    uint256 public reservePool;   // reserve (V)
    uint256 public totalShares;   // supply (V)
    mapping(address => uint256) public balanceOf;

    /// Trivial mean helper; internal+pure so it is not itself an entrypoint.
    function _avg(uint256 x, uint256 y) internal pure returns (uint256) {
        return (x + y) / 2;
    }

    /// @dev VULNERABLE: prices at _avg(pricePre, pricePost) over self-mutated V.
    function redeem(uint256 sharesToBurn) external returns (uint256 assetsOut) {
        // p0: price from the CURRENT (pre-burn) reserve/supply.
        uint256 pricePre = (reservePool * 1e18) / totalShares;

        // post-burn supply -- the state this same function is about to write.
        uint256 sharesAfter = totalShares - sharesToBurn;

        // p1: estimated price AFTER the burn, from the post-burn supply.
        uint256 pricePost = (reservePool * 1e18) / sharesAfter;

        // Endpoint average of two reads straddling the mutation, via the
        // underscore-prefixed helper -> not invariant under call-splitting.
        assetsOut = sharesToBurn * _avg(pricePre, pricePost) / 1e18;

        // Mutate the same reserve/supply variables the price was read from.
        totalShares = sharesAfter;
        reservePool = reservePool - assetsOut;
        balanceOf[msg.sender] -= sharesToBurn;
        payable(msg.sender).transfer(assetsOut);
    }
}
