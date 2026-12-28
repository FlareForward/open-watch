// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// USM-style stablecoin redemption. Reproduces the 2026-08-10 defund() /
/// ethFromDefund() split-invariant pricing bug (~$136K drained).
///
/// The payout averages a PRE-burn sell price and a POST-burn sell price that
/// straddle the very supply mutation this function performs. Because the price
/// is a midpoint of the two endpoints, splitting one large defund() into many
/// small ones (or batching many into one) does NOT conserve the payout:
///   sum_i defund(x_i) != defund(sum_i x_i)
/// and the sign of the gap is attacker-controllable by fragmenting calls.
contract VulnDefund {
    uint256 public ethPool;          // reserve (V)
    uint256 public usmTotalSupply;   // supply (V)
    mapping(address => uint256) public balanceOf;

    /// @dev VULNERABLE: prices at (sellPriceNow + sellPriceAfter) / 2.
    function defund(uint256 usmToBurn) external returns (uint256 ethOut) {
        // p0: sell price from the CURRENT (pre-burn) reserve/supply.
        uint256 sellPriceNow = (ethPool * 1e18) / usmTotalSupply;

        // post-burn supply -- the state this same function is about to write.
        uint256 supplyAfter = usmTotalSupply - usmToBurn;

        // p1: estimated sell price AFTER the burn, from the post-burn supply.
        uint256 sellPriceAfter = (ethPool * 1e18) / supplyAfter;

        // Endpoint average of two reads straddling the mutation -> not
        // invariant under call-splitting.
        ethOut = usmToBurn * (sellPriceNow + sellPriceAfter) / 2 / 1e18;

        // Mutate the same reserve/supply variables the price was read from.
        usmTotalSupply = supplyAfter;
        ethPool = ethPool - ethOut;
        balanceOf[msg.sender] -= usmToBurn;
        payable(msg.sender).transfer(ethOut);
    }
}
