// SPDX-License-Identifier: MIT
// EXPECT: OpenTargetRouter.bridge, SelfServiceSelectorRouter.bridge
// A selector list alone, or one the caller can write to, does not clear.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract OpenTargetRouter {
    mapping(bytes4 => bool) public allowedSelectors;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedSelectors[bytes4(data[:4])], "selector not allowed");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract SelfServiceSelectorRouter {
    mapping(address => bool) public allowedTargets;
    mapping(address => mapping(bytes4 => bool)) public mySelectors;

    function allow(bytes4 selector) external {
        mySelectors[msg.sender][selector] = true;
    }

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        require(mySelectors[msg.sender][bytes4(data[:4])], "selector not allowed");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
