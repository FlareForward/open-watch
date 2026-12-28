// SPDX-License-Identifier: MIT
// EXPECT: GuardedWithStrings.forward
// Expected because an approved-target list does not clear caller-written call data.
// Comments are not code: a block comment and a line comment that contain a pull and unbalanced brackets must neither create approval evidence nor break parsing. The guarded router below has string literals full of brackets.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract CommentedOutPull {
    /* old version: IERC20(token).transferFrom(msg.sender, address(this), amt) ( [ { */
    /*/ a block comment that starts with a slash-star-slash ( [ { */
    // old version too: IERC20(token).transferFrom(msg.sender, address(this), amt) (
    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract GuardedWithStrings {
    mapping(address => bool) public allowedTargets;
    event Note(string text);

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function forward(address target, bytes calldata data) external {
        require(allowedTargets[target], "target ( not { allowed [ ; here, now");
        emit Note("opening ( { [ and no closing");
        (bool ok, ) = target.call(data);
        require(ok, "call } ] ) failed");
    }
}
