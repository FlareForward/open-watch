// SPDX-License-Identifier: MIT
// EXPECT: none
// Target list plus a list of one fixed, non-drain selector: the caller cannot choose what the call does.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}
interface IBridge { function bridgeOut(uint256 amount) external; }

contract SelectorPinnedListRouter {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        require(bytes4(data[:4]) == IBridge.bridgeOut.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
