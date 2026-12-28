// SPDX-License-Identifier: MIT
// EXPECT: ShapeRouter.viaPayable, ShapeRouter.viaAddress
// Receiver spelled payable(target).call{value: ...}(data) and address(target).call(data).
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract ShapeRouter {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function viaPayable(address target, bytes calldata data) external payable {
        (bool ok, ) = payable(target).call{value: msg.value}(data);
        require(ok);
    }

    function viaAddress(address target, bytes calldata data) external {
        (bool ok, ) = address(target).call(data);
        require(ok);
    }
}
