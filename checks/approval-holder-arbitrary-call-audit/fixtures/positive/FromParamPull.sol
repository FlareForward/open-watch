// SPDX-License-Identifier: MIT
// EXPECT: PullAndCall.run
// Spender pulls from a caller-supplied `from` (an approval holder) and then makes a caller-chosen call.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract PullAndCall {
    function run(address token, address from, uint256 amt, address target, bytes calldata data) external {
        IERC20(token).transferFrom(from, address(this), amt);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
