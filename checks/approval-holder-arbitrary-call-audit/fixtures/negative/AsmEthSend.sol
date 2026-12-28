// SPDX-License-Identifier: MIT
// EXPECT: none
// Assembly ETH payout with no input data.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract AsmPayout {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function payout(address to, uint256 amt) external {
        assembly {
            let ok := call(gas(), to, amt, 0, 0, 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }
}
