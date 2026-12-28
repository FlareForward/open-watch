// SPDX-License-Identifier: MIT
// EXPECT: none
// Pure multicall utility: no pull, and the only allowance-spender wording sits in a header comment outside the contract.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

// Historical note: users approve this router in the legacy Zap contract, which is not part of this file.

contract PlainMulticall {
    // owner can approve the new fee schedule before it takes effect
    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
