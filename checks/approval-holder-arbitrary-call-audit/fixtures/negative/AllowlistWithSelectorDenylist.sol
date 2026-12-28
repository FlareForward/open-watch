// SPDX-License-Identifier: MIT
// EXPECT: none
// Target list plus a selector denylist that covers transferFrom and approve.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
}

contract DenylistedSelectorListRouter {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        bytes4 s = bytes4(data[:4]);
        require(s != IERC20.transferFrom.selector && s != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
