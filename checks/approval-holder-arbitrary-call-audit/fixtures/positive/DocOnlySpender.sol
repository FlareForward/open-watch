// SPDX-License-Identifier: MIT
// EXPECT: Zap.forward
// No pull in the contract: it is documented as the allowance spender, which is the third evidence form.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract Zap {
    /// @dev Users approve this router once; every swap spends that standing allowance.
    function forward(address target, bytes calldata data) external payable {
        (bool ok, ) = target.call{value: msg.value}(data);
        require(ok);
    }
}
