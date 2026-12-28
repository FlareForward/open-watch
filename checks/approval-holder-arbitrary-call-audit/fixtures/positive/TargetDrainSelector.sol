// SPDX-License-Identifier: MIT
// EXPECT: DrainRouter.pullFor
// Parameter target with a fixed transferFrom selector: attacker picks the token and the victim.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract DrainRouter {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function pullFor(address token, address victim, uint256 amt) external {
        (bool ok, ) = token.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, msg.sender, amt));
        require(ok);
    }
}
