// SPDX-License-Identifier: MIT
// EXPECT: none
// Selector arrives as its own parameter and is denylisted before abi.encodeWithSelector(sel, ...), built inline or through a local.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract HeadRouter {
    address public immutable exchange;

    constructor(address ex) {
        exchange = ex;
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function viaLocal(bytes4 sel, uint256 amt) external {
        bytes memory payload = abi.encodeWithSelector(sel, amt);
        require(sel != IERC20.transferFrom.selector && sel != IERC20.approve.selector, "selector");
        (bool ok, ) = exchange.call(payload);
        require(ok);
    }

    function direct(bytes4 sel, uint256 amt) external {
        require(sel != IERC20.transferFrom.selector && sel != IERC20.approve.selector, "selector");
        (bool ok, ) = exchange.call(abi.encodeWithSelector(sel, amt));
        require(ok);
    }
}
