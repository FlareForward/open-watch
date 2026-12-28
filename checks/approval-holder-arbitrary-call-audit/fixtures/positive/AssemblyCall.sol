// SPDX-License-Identifier: MIT
// EXPECT: AsmRouter.exec
// Raw assembly call(gas(), target, ..., add(data, 32), mload(data), ...) with parameter target and calldata.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract AsmRouter {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes memory data) external {
        assembly {
            let ok := call(gas(), target, 0, add(data, 32), mload(data), 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }
}
