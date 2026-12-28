// SPDX-License-Identifier: MIT
// EXPECT: HandRolledPull.safeTransferFrom
// A hand-rolled safeTransferFrom(token, from, to, amount) helper: deposit() passes msg.sender as `from` (harmless) but pullFor() passes a caller-supplied `from`, so the helper's low-level transferFrom call spends other users' allowances.
pragma solidity ^0.8.20;

contract HandRolledPull {
    function safeTransferFrom(address token, address from, address to, uint256 value) internal {
        (bool ok, ) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, value));
        require(ok);
    }

    function deposit(address tokenIn, uint256 amt) external {
        safeTransferFrom(tokenIn, msg.sender, address(this), amt);
    }

    function pullFor(address tokenIn, address from, uint256 amt) external {
        safeTransferFrom(tokenIn, from, address(this), amt);
    }
}
