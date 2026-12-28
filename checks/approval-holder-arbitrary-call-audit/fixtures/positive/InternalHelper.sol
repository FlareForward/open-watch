// SPDX-License-Identifier: MIT
// EXPECT: InternalRouter._exec
// The call sits in an internal helper reached with parameter arguments from an external entry point.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract InternalRouter {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function swap(address target, bytes calldata data) external {
        _exec(target, data);
    }

    function _exec(address t, bytes memory d) internal {
        (bool ok, ) = t.call(d);
        require(ok);
    }
}
