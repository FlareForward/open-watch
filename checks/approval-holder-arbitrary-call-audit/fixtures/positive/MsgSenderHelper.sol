// SPDX-License-Identifier: MIT
// EXPECT: CtxRouter.exec
// Pull through the _msgSender() helper instead of msg.sender.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract CtxRouter {
    function _msgSender() internal view returns (address) {
        return msg.sender;
    }

    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(_msgSender(), address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
