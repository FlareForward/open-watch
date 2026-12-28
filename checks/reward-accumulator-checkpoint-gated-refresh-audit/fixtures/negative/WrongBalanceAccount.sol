// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

interface ISyntheticWrongAccountToken { function balanceOf(address) external view returns (uint256); }

/// @notice Synthetic control for detector testing; not victim source.
contract WrongBalanceAccount {
    ISyntheticWrongAccountToken public token;
    uint256 public checkpoint;
    uint256 public accumulator;

    function update(address user, bool refresh) external {
        uint256 live = token.balanceOf(user);
        accumulator += live - checkpoint;
        if (refresh) checkpoint = live;
    }
}
