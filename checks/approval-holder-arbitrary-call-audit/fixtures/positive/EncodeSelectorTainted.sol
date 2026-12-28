// SPDX-License-Identifier: MIT
// EXPECT: SelectorRouter.trade
// Fixed target but the 4-byte selector is a parameter: abi.encodeWithSelector(sel, amt) hands the attacker the head of the calldata.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract SelectorRouter {
    address public immutable exchange;

    constructor(address ex) {
        exchange = ex;
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function trade(bytes4 sel, uint256 amt) external {
        (bool ok, ) = exchange.call(abi.encodeWithSelector(sel, amt));
        require(ok);
    }
}
