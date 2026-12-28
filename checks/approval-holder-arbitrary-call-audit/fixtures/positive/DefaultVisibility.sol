// SPDX-License-Identifier: MIT
// EXPECT: OldStyle.exec, OldStyle.viaCondition
// Solidity 0.4 function without a visibility keyword is public, so the call is reachable by anyone.
pragma solidity ^0.4.24;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract OldStyle {
    bool public open;
    mapping(address => bool) public allowedTargets;

    modifier whenOpen {
        require(open, "closed");
        _;
    }

    function pull(address token, uint256 amt) public {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes data) whenOpen {
        require(target.call(data));
    }

    // The allowlist test and the call share one condition: not a guard that dominates the call.
    function viaCondition(address target, bytes data) public {
        if (!allowedTargets[target] || !target.call(data)) {
            revert();
        }
    }
}
