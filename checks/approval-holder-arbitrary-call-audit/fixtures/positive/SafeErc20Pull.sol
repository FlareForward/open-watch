// SPDX-License-Identifier: MIT
// EXPECT: LibPullRouter.exec
// Library-form pull SafeERC20.safeTransferFrom(token, msg.sender, ...) with a state token (msg.sender is argument 1).
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

library SafeERC20 {
    function safeTransferFrom(IERC20 token, address from, address to, uint256 value) internal {
        token.transferFrom(from, to, value);
    }
}

contract LibPullRouter {
    IERC20 public immutable token;

    constructor(IERC20 t) {
        token = t;
    }

    function deposit(uint256 amt) external {
        SafeERC20.safeTransferFrom(token, msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
