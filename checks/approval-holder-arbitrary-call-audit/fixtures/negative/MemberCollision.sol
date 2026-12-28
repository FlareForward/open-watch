// SPDX-License-Identifier: MIT
// EXPECT: none
// Storage struct members share names with parameters: cfg.token and cfg.target[i] are not parameter-derived.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract CollisionRouter {
    struct Config {
        address token;
        address[] target;
    }

    Config public cfg;

    function depositFor(address token, address victim, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
        (bool ok, ) = cfg.token.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }

    function viaArray(address target, address victim, uint256 i, uint256 amt) external {
        target;
        (bool ok, ) = cfg.target[i].call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }
}
