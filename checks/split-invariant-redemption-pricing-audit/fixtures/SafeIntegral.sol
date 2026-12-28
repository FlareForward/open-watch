// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Clean control: a bonding-curve redemption that pays the exact CURVE INTEGRAL
/// between the pre- and post-supply, i.e. a difference of cumulative antiderivatives
/// -- NOT an endpoint midpoint. The integral is partition-invariant by construction:
///   integral(a,c) == integral(a,b) + integral(b,c)
/// so fragmenting the call conserves the payout. Must be SILENT.
contract SafeIntegral {
    uint256 public totalSupply;   // supply (V)
    uint256 public reserve;       // reserve (V)
    mapping(address => uint256) public balanceOf;

    /// Cumulative area under the price curve from 0 to `s` (illustrative).
    function _curveIntegral(uint256 s) internal pure returns (uint256) {
        return (s * s) / (2 * 1e18);
    }

    function redeem(uint256 amount) external returns (uint256 payout) {
        uint256 supplyBefore = totalSupply;
        uint256 supplyAfter = totalSupply - amount;

        // Exact integral of the curve between the two supply points -- a
        // cumulative difference, not (p0 + p1) / 2.
        payout = _curveIntegral(supplyBefore) - _curveIntegral(supplyAfter);

        totalSupply = supplyAfter;
        reserve = reserve - payout;
        balanceOf[msg.sender] -= amount;
        payable(msg.sender).transfer(payout);
    }
}
