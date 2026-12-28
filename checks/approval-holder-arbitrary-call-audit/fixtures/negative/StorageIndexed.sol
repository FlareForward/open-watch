// SPDX-License-Identifier: MIT
// EXPECT: none
// Target comes from a storage array indexed by a parameter (the loaded address is not attacker-chosen); selector is transferFrom with a caller-supplied victim.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract BasketRouter {
    address[] public tokens;

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function depositAll(uint256 i, address victim, uint256 amt) external {
        (bool ok, ) = tokens[i].call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }

    function depositOffset(uint256 i, uint256 off, address victim, uint256 amt) external {
        (bool ok, ) = tokens[i + off].call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }
}
