// SPDX-License-Identifier: MIT
// EXPECT: none
// Target list plus a list of allowed selectors: the common router form.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract SelectorMappedRouter {
    mapping(address => bool) public allowedTargets;
    mapping(bytes4 => bool) public allowedSelectors;
    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        require(allowedSelectors[bytes4(data[:4])], "selector not allowed");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract PerTargetSelectorRouter {
    mapping(address => bool) public allowedTargets;
    mapping(address => mapping(bytes4 => bool)) public allowedPairs;
    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        bytes4 selector = bytes4(data[:4]);
        if (!allowedPairs[target][selector]) revert();
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
