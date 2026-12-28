// SPDX-License-Identifier: MIT
// EXPECT: GuardedAsm.exec
// Expected because an approved-target list does not clear caller-written call data.
// Assembly call after an allowlist check on the target.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract GuardedAsm {
    mapping(address => bool) public allowedTargets;

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes memory data) external {
        require(allowedTargets[target], "target");
        assembly {
            let ok := call(gas(), target, 0, add(data, 32), mload(data), 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }
}
